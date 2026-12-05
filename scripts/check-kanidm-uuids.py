#!/usr/bin/env python3
"""Compare persistent system identifiers with the actual merged upstream revision."""
import argparse
import json
import re
import sys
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
    for name, value in registry.items():
        if extras.get(name) != value:
            errors.append(f"registered fork UUID changed, removed, or absorbed: {name}: {value}")
    for name in extras.keys() - registry.keys():
        errors.append(f"unregistered fork UUID: {name}")
    return errors

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--fork", type=Path, default=Path("server/lib/src/constants/uuids.rs"))
    parser.add_argument("--registry", type=Path, default=Path("scripts/kubidm-uuid-registry.json"))
    args = parser.parse_args()
    errors = check(parse(args.upstream), parse(args.fork), json.loads(args.registry.read_text()))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Kanidm UUID parity and Kubidm namespace: OK")
    return 0

if __name__ == "__main__":
    sys.exit(main())
