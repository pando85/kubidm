#!/usr/bin/env python3
"""Compare persistent system identifiers with the actual merged upstream revision."""
import argparse
import json
import re
import sys
import subprocess
from collections import Counter
import uuid
from pathlib import Path

PATTERN = re.compile(r'\bconst\s+(\w+)\s*:\s*Uuid\s*=\s*uuid!\(\s*"([^"]+)"\s*\)')

def parse(path):
    source = path.read_text()
    pairs = PATTERN.findall(source)
    if not pairs or len(pairs) != len(re.findall(r'\bconst\s+\w+\s*:\s*Uuid\s*=', source)):
        raise ValueError(f"{path}: unrecognized UUID constant or empty input")
    result = {}
    seen = {}
    for name, value in pairs:
        value = str(uuid.UUID(value))
        if name in result or value in seen:
            raise ValueError(f"{path}: duplicate UUID/name {name} {value} ({seen.get(value)})")
        result[name] = value
        seen[value] = name
    return result

def registry_uuid(entry):
    """The UUID of a registry entry: a UUID string, or a retired entry
    {"uuid": "...", "retired": "<why>"}. A retired UUID keeps its constant, so that
    it can never be reused (duplicate values are rejected)."""
    if isinstance(entry, str):
        return entry
    if (isinstance(entry, dict) and set(entry) == {"uuid", "retired"}
            and isinstance(entry["uuid"], str) and isinstance(entry["retired"], str)
            and entry["retired"].strip()):
        return entry["uuid"]
    raise ValueError(f"invalid registry entry: {entry!r}")


def is_retired(entry):
    return isinstance(entry, dict)


def check_history(previous, registry):
    """A registered UUID may be retired, but never changed, removed or reactivated."""
    errors = []
    for name, entry in previous.items():
        current = registry.get(name)
        if current is None or registry_uuid(current) != registry_uuid(entry):
            errors.append(f"historical fork UUID changed or removed: {name}")
        elif is_retired(entry) and not is_retired(current):
            errors.append(f"retired fork UUID reactivated: {name}")
    return errors


def check(upstream, fork, registry):
    errors = []
    for name, value in upstream.items():
        if fork.get(name) != value:
            errors.append(f"upstream UUID changed or missing: {name}: {value} != {fork.get(name)}")
    extras = {name: value for name, value in fork.items() if name not in upstream}
    for name, value in extras.items():
        prefix = ("ffff4b55" if name.startswith("UUID_SCHEMA") else
                  "ffffff4b55" if name.startswith("UUID_IDM_ACP") else "00004b55")
        if not value.startswith("00000000-0000-0000-0000-" + prefix):
            errors.append(f"fork UUID outside namespace: {name}: {value}")
    for name, entry in registry.items():
        value = registry_uuid(entry)
        if extras.get(name) != value:
            errors.append(f"registered fork UUID changed, removed, or absorbed: {name}: {value}")
    for name in extras.keys() - registry.keys():
        errors.append(f"unregistered fork UUID: {name}")
    return errors

def parse_syntax(path):
    source = path.read_text()
    match = re.search(r'pub enum SyntaxType\s*\{([^}]+)\}', source)
    if not match:
        raise ValueError(f"{path}: SyntaxType missing")
    result = {}
    seen = set()
    for raw in match.group(1).splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line or line == "#[default]":
            continue
        variant = re.fullmatch(r'(\w+)\s*=\s*(\d+),', line)
        if not variant:
            raise ValueError(f"{path}: unrecognized SyntaxType line: {line}")
        name, number = variant.group(1), int(variant.group(2))
        if name in result or number in seen:
            raise ValueError(f"{path}: duplicate SyntaxType {name} {number}")
        result[name] = number
        seen.add(number)
    return result

def check_syntax(upstream, fork):
    errors = [f"upstream SyntaxType changed or missing: {name}: {number}"
              for name, number in upstream.items() if fork.get(name) != number]
    for name in fork.keys() - upstream.keys():
        if fork[name] < 32768:
            errors.append(f"fork SyntaxType outside private range: {name}")
    if fork.get("TimeBoundedMember") != 32768:
        errors.append("registered TimeBoundedMember SyntaxType changed or missing")
    return errors

def literal_occurrences(revision, values):
    """Audit the tracked tree, including docs/fixtures, not a search index."""
    if not values:
        return Counter()
    command = [
        "git", "grep", "-n", "-I", "-i", "-F", "-f", "-", revision, "--", ".",
        ":(exclude)server/lib/src/constants/uuids.rs",
        ":(exclude)scripts/kubidm-uuid-registry.json",
        ":(exclude)scripts/kubidm-retired-uuids.json",
    ]
    completed = subprocess.run(
        command, input="\n".join(sorted(values)) + "\n",
        text=True, capture_output=True, check=False,
    )
    if completed.returncode not in (0, 1):
        raise RuntimeError(completed.stderr)
    matches = Counter()
    for line in completed.stdout.splitlines():
        # git grep <rev> prefixes revision:path:line:content. Do not compare
        # line numbers; an upstream merge can shift an otherwise identical line.
        _, path, _, content = line.split(":", 3)
        matches[(path, content)] += 1
    return matches


def check_literals(upstream_revision, retired, registry):
    values = set(retired.values()) | {registry_uuid(entry) for entry in registry.values()}
    inherited = literal_occurrences(upstream_revision, values)
    actual = literal_occurrences("HEAD", values)
    return [
        f"{path}: forbidden hard-coded or retired UUID (use the named constant): {line}"
        for path, line in actual - inherited
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--fork", type=Path, default=Path("server/lib/src/constants/uuids.rs"))
    parser.add_argument("--registry", type=Path, default=Path("scripts/kubidm-uuid-registry.json"))
    parser.add_argument("--upstream-value", type=Path, required=True)
    parser.add_argument("--fork-value", type=Path, default=Path("server/lib/src/value.rs"))
    parser.add_argument("--previous-registry", type=Path)
    parser.add_argument("--upstream-revision")
    parser.add_argument("--retired", type=Path, default=Path("scripts/kubidm-retired-uuids.json"))
    args = parser.parse_args()
    registry = json.loads(args.registry.read_text())
    errors = check(parse(args.upstream), parse(args.fork), registry)
    errors.extend(check_syntax(parse_syntax(args.upstream_value), parse_syntax(args.fork_value)))
    if args.previous_registry:
        previous = json.loads(args.previous_registry.read_text())
        errors.extend(check_history(previous, registry))
    if args.upstream_revision:
        retired = json.loads(args.retired.read_text())
        errors.extend(check_literals(args.upstream_revision, retired, registry))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Kanidm UUID and SyntaxType parity and Kubidm namespaces: OK")
    return 0

if __name__ == "__main__":
    sys.exit(main())
