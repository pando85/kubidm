#!/usr/bin/env python3
"""Compare the extension level snapshot with earlier revisions.

The unit test `test_kubidm_extension_level_snapshot` ties the snapshot to the code. This
guard rejects a snapshot that changed although the release rule forbids it:

- against a base revision, a change of the fork's stored data needs a higher level;
- against the last stable release of the same MAJOR.MINOR series, neither may change. The same
  goes for the stored data that an upstream sync brings (value variants and schema) and for
  the domain level;
- against the last stable release of an earlier series, a new series needs a higher domain
  level, because that is what stops replication between old and new servers. `-dev` versions
  are exempt: they never replicate with a stable release.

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
CONSTANTS = "server/lib/src/constants/mod.rs"
MIGRATION_DATA = "server/lib/src/migration_data"
# What an older server doesn't need to know to read an entry.
IGNORED_FIELDS = re.compile(
    r'\bdescription:\s*(?:String::from\()?\s*"(?:[^"\\]|\\.)*"[\s,]*'
    r"(?:\)|\.(?:to_string|into)\(\))\s*,"
    r"|\b(?:indexed|sync_allowed):\s*(?:true|false)\s*,", re.DOTALL)


def git(*args):
    return subprocess.run(["git", *args], text=True, capture_output=True, check=True).stdout


def snapshot_at(revision):
    """The snapshot of a revision, None if it has none."""
    if not git("ls-tree", "--name-only", revision, "--", SNAPSHOT).strip():
        return None
    return json.loads(git("show", f"{revision}:{SNAPSHOT}"))


def changes_of(old, new):
    old, new = set(old), set(new)
    return ([f"  + {line}" for line in sorted(new - old)]
            + [f"  - {line}" for line in sorted(old - new)])


def fork_changes(old, new):
    return changes_of(old["fork"], new["fork"])


def domain_level(constants):
    """The name and the number of the domain level that a server migrates to."""
    name = re.search(r"^pub const DOMAIN_TGT_LEVEL: DomainVersion = (DOMAIN_LEVEL_\w+);",
                     constants, re.MULTILINE)
    number = name and re.search(rf"^pub const {name[1]}: DomainVersion = (\d+);",
                                constants, re.MULTILINE)
    if not number:
        raise ValueError(f"DOMAIN_TGT_LEVEL not found in {CONSTANTS}")
    return name[1], int(number[1])


def schema_definitions(definitions, loaded):
    """The attributes and classes of a `schema.rs` that the `mod.rs` beside it loads.

    Each is the text of its definition, without comments and IGNORED_FIELDS.
    """
    bodies = {}
    for item in re.split(r"^pub static ", definitions, flags=re.MULTILINE)[1:]:
        name = re.match(r"\w+", item)[0]
        body = re.sub(r"//[^\n]*", "", IGNORED_FIELDS.sub("", item))
        body = re.search(r"\b(Schema(?:Attribute|Class) \{.*?)\}\s*(?:\}\s*,?\s*)?\)\s*;",
                         body, re.DOTALL)
        if body is None:
            raise ValueError(f"can't read the definition of {name}")
        # Without the layout, which rustfmt may change.
        bodies[name] = re.sub(r",(?=[\])}]|$)", "", re.sub(r"\s+", "", body[1]))
    names = re.findall(r"\b(SCHEMA_(?:ATTR|CLASS)_\w+)\.clone\(\)",
                       re.sub(r"//[^\n]*", "", loaded))
    return {bodies[name] for name in names}


def schema(read, level_name):
    """The upstream schema of a revision, whose files `read` returns."""
    directories = ("system", level_name.replace("DOMAIN_LEVEL_", "dl_").lower())
    return set().union(*(
        schema_definitions(read(f"{MIGRATION_DATA}/{directory}/schema.rs"),
                           read(f"{MIGRATION_DATA}/{directory}/mod.rs"))
        for directory in directories))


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
    """Compare with a release of the same series."""
    changes = (fork_changes(released, current)
               + changes_of(released["upstream"], current["upstream"])
               + changes_of(released["schema"], current["schema"]))
    for name in ("domain_level", "level"):
        if current[name] != released[name]:
            changes.insert(0, f"  {name} {released[name]} -> {current[name]}")
    if not changes:
        return []
    return [f"changed since the stable release {tag} of this series:", *changes,
            "A patch release must not change the stored data, also not through an upstream "
            "sync: take the change out, or move the workspace version to the next MAJOR.MINOR."]


def check_new_series(tag, released, current, version):
    """Compare with a release of an earlier series."""
    if version.endswith("-dev") or current["domain_level"] > released["domain_level"]:
        return []
    return [f"version {version} starts a new series, but its domain level "
            f"{current['domain_level']} is not higher than {released['domain_level']} of the "
            f"stable release {tag}.",
            "Servers of both would replicate with each other, although the new series may store "
            "data that the old one can't read. Merge the upstream series with its domain level "
            "first, or stay on the old MAJOR.MINOR."]


def stable_tags(version, tags):
    """The stable tags of the series of `version`, the latest first."""
    major, minor = version.split(".")[:2]
    pattern = re.compile(rf"v{major}\.{minor}\.(\d+)")
    matches = [(int(m.group(1)), tag) for tag in tags if (m := pattern.fullmatch(tag))]
    return [tag for _, tag in sorted(matches, reverse=True)]


def earlier_stable_tags(version, tags):
    """The stable tags of all series before that of `version`, the latest first."""
    series = tuple(int(part) for part in version.split(".")[:2])
    versions = [(tuple(int(part) for part in tag[1:].split(".")), tag)
                for tag in tags if re.fullmatch(r"v\d+\.\d+\.\d+", tag)]
    return [tag for number, tag in sorted(versions, reverse=True) if number[:2] < series]


def with_levels(snapshot, read):
    """The snapshot with what it doesn't record, from the sources that `read` returns."""
    name, number = domain_level(read(CONSTANTS))
    return snapshot | {"domain_level": number, "schema": schema(read, name)}


def latest_release(tags):
    """The first of the tags that holds a snapshot, and its content."""
    for tag in tags:
        revision = f"refs/tags/{tag}"
        released = snapshot_at(revision)
        if released is not None:
            return tag, with_levels(released, lambda path: git("show", f"{revision}:{path}"))
    return None, None


def check_releases(version, tags, current):
    """The errors, and the tags that `current` was compared with."""
    errors = []
    tag, released = latest_release(stable_tags(version, tags))
    earlier_tag, earlier = latest_release(earlier_stable_tags(version, tags))
    if released is not None:
        errors.extend(check_stable(tag, released, current))
    if earlier is not None:
        errors.extend(check_new_series(earlier_tag, earlier, current, version))
    return errors, [name for name in (tag, earlier_tag) if name is not None]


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
    # Also without a stable tag, so that a source this can't read is noticed at once.
    current = with_levels(current, lambda path: Path(path).read_text())
    found, compared = check_releases(version, git("tag", "--list").split(), current)
    errors.extend(found)

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Kubidm extension level {current['level']}: OK "
          f"(compared with {', '.join(compared) or 'no stable release yet'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
