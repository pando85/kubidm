#!/usr/bin/env python3
"""Guard the persisted type declarations and wire tags against merged upstream."""
import argparse
import re
import sys
from pathlib import Path

DECL = re.compile(
    r"^(?:(?:#\[[^\]]*\][ \t]*\n)|(?://[^\n]*\n))*"
    r"(?:pub(?:\(crate\))?\s+)?(?:enum|struct)\s+(\w+)[^\n]*\{\n[\s\S]*?^\}",
    re.M,
)
FORK_TYPE = "DbValueTimeBoundedMemberV1"
FORK_VARIANT = '#[serde(rename="KUBIDM_TB")]TimeBoundedMember(Vec<DbValueTimeBoundedMemberV1>),'


def declarations(source):
    result = {}
    for match in DECL.finditer(source):
        name = match.group(1)
        if name in result:
            raise ValueError(f"duplicate declaration {name}")
        # Ignore formatting and ordinary line comments, but retain serde attributes,
        # type parameters, variant order, field names and field types.
        body = re.sub(r"^\s*//[^\n]*\n", "", match.group(), flags=re.M)
        result[name] = re.sub(r"\s+", "", body)
    if not result:
        raise ValueError("no persisted declarations recognized")
    return result


def compare(upstream, fork, file):
    errors = []
    extras = set(fork) - set(upstream)
    permitted = {FORK_TYPE} if file == "dbvalue.rs" else set()
    if extras != permitted:
        errors.append(f"{file}: unexpected fork-only declarations: {extras ^ permitted}")
    for name, body in upstream.items():
        actual = fork.get(name, "")
        if name == "DbValueSetV2":
            if actual.count(FORK_VARIANT) != 1:
                errors.append(f"{file}: registered fork wire tag missing or changed")
            actual = actual.replace(FORK_VARIANT, "")
            if 'rename="KUBIDM_TB"' in body:
                errors.append(f"{file}: upstream collided with fork wire tag")
        if actual != body:
            errors.append(f"{file}: persisted declaration differs from upstream: {name}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument(
        "--fork", type=Path, default=Path("server/lib/src/be")
    )
    args = parser.parse_args()
    errors = []
    for file in ("dbentry.rs", "dbvalue.rs"):
        errors.extend(compare(
            declarations((args.upstream / file).read_text()),
            declarations((args.fork / file).read_text()),
            file,
        ))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Persisted declarations and fork wire tag: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
