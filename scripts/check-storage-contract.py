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
# The registered variants that the fork adds to an upstream enum, without whitespace.
FORK_VARIANTS = {
    "DbValueSetV2": (
        '#[serde(rename="KUBIDM_TB")]TimeBoundedMember(Vec<DbValueTimeBoundedMemberV1>),'
    ),
    "DbValueIntentTokenStateV1": (
        '#[serde(rename="KUBIDM_ISSUED")]Issued{by:Uuid,verified_ago:Option<Duration>,'
        'state:Box<DbValueIntentTokenStateV1>,},'
    ),
}


def declarations(source):
    result = {}
    for match in DECL.finditer(source):
        name = match.group(1)
        if name in result:
            raise ValueError(f"duplicate declaration {name}")
        # Ignore formatting and ordinary line comments, but retain serde attributes,
        # type parameters, variant order, field names and field types.
        body = re.sub(r"^\s*//[^\n]*\n", "", match.group(), flags=re.M)
        result[name] = re.sub(
            r'"(?:\\.|[^"\\])*"|\s+',
            lambda match: match.group() if match.group().startswith('"') else "",
            body,
        )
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
        if name in FORK_VARIANTS:
            variant = FORK_VARIANTS[name]
            if actual.count(variant) != 1:
                errors.append(f"{file}: registered fork wire tag missing or changed: {name}")
            actual = actual.replace(variant, "")
            if 'rename="KUBIDM_' in body:
                errors.append(f"{file}: upstream collided with fork wire tag: {name}")
        if actual != body:
            errors.append(f"{file}: persisted declaration differs from upstream: {name}")
    return errors


# Persisted version constants: upstream domain/patch levels and the one-off index
# version. Fork extension levels (KUBIDM_EXTENSION_*) are versioned separately.
VERSION_CONST = re.compile(
    r"^((?:#\[[^\]]*\][ \t]*\n)*)pub\s+const\s+"
    r"((?:DOMAIN|PATCH_LEVEL)_\w+|SYSTEM_INDEX_VERSION)\s*:\s*([^=]+?)\s*=\s*([^;]+);",
    re.M,
)


def version_constants(source):
    """Map each persisted version constant (with its cfg attributes) to its value."""
    result = {}
    for match in VERSION_CONST.finditer(source):
        attrs = re.sub(r"\s+", "", match.group(1))
        key = f"{attrs}{match.group(2)}"
        if key in result:
            raise ValueError(f"duplicate version constant {key}")
        result[key] = re.sub(r"\s+", "", f"{match.group(3)}={match.group(4)}")
    for required in ("SYSTEM_INDEX_VERSION", "DOMAIN_TGT_LEVEL", "DOMAIN_TGT_PATCH_LEVEL"):
        if not any(key.endswith(required) for key in result):
            raise ValueError(f"version constant {required} not recognized")
    return result


def compare_versions(upstream, fork):
    errors = []
    for key in sorted(upstream.keys() | fork.keys()):
        if upstream.get(key) != fork.get(key):
            errors.append(
                f"constants/mod.rs: persisted version constant differs from upstream: "
                f"{key}: {upstream.get(key)} != {fork.get(key)}"
            )
    return errors


def sqlite_layout(source):
    """The on-disk sqlite layout: version keys, id2entry steps and table definitions."""
    layout = {
        "version keys": sorted(
            re.sub(r"\s+", "", m)
            for m in re.findall(r"^\s*const\s+(DBV_\w+\s*:[^;]+);", source, re.M)
        ),
        "id2entry versions": re.findall(r"\bdbv_id2entry\s*=\s*(\d+)\s*;", source),
        "id2entry minimum": re.findall(
            r"\bdbv_id2entry\s*!=\s*0\s*&&\s*dbv_id2entry\s*<\s*(\d+)", source
        ),
        "tables": sorted(
            re.sub(r"\s+", " ", m)
            for m in re.findall(r"CREATE\s+(?:TABLE|INDEX)[^\"]*", source)
        ),
    }
    if not all(layout.values()):
        raise ValueError(f"sqlite layout not recognized: {layout}")
    return layout


def compare_layout(upstream, fork):
    return [
        f"idl_sqlite.rs: on-disk {name} differ from upstream: {upstream[name]} != {fork.get(name)}"
        for name in upstream
        if upstream[name] != fork.get(name)
    ]


def index_names(source):
    match = re.search(r"fn as_idx_str\(&self\) -> &str \{([\s\S]*?)^    \}", source, re.M)
    if not match:
        raise ValueError("IndexType::as_idx_str not recognized")
    return re.sub(r"\s+", "", match.group(1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument(
        "--fork", type=Path, default=Path("server/lib/src/be")
    )
    parser.add_argument("--upstream-value", type=Path, required=True)
    parser.add_argument("--upstream-proto", type=Path, required=True)
    parser.add_argument("--upstream-constants", type=Path, required=True,
                        help="upstream server/lib/src/constants/mod.rs")
    parser.add_argument("--upstream-sqlite", type=Path, required=True,
                        help="upstream server/lib/src/be/idl_sqlite.rs")
    parser.add_argument("--fork-constants", type=Path,
                        default=Path("server/lib/src/constants/mod.rs"))
    parser.add_argument("--fork-sqlite", type=Path,
                        default=Path("server/lib/src/be/idl_sqlite.rs"))
    args = parser.parse_args()
    errors = []
    for file in ("dbentry.rs", "dbvalue.rs", "dbrepl.rs", "keystorage.rs"):
        errors.extend(compare(
            declarations((args.upstream / file).read_text()),
            declarations((args.fork / file).read_text()),
            file,
        ))
    for up, local, names in (
        (args.upstream_value, Path("server/lib/src/value.rs"), ("IndexType", "CredentialType")),
        (args.upstream_proto, Path("proto/src/internal/mod.rs"), ("UiHint",)),
    ):
        canonical = declarations(up.read_text())
        actual = declarations(local.read_text())
        for name in names:
            if name not in canonical or canonical[name] != actual.get(name):
                errors.append(f"{local}: persisted numeric enum differs: {name}")
    errors.extend(compare_versions(
        version_constants(args.upstream_constants.read_text()),
        version_constants(args.fork_constants.read_text()),
    ))
    errors.extend(compare_layout(
        sqlite_layout(args.upstream_sqlite.read_text()),
        sqlite_layout(args.fork_sqlite.read_text()),
    ))
    if index_names(args.upstream_value.read_text()) != index_names(
        Path("server/lib/src/value.rs").read_text()
    ):
        errors.append("server/lib/src/value.rs: persisted index table names differ: as_idx_str")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Persisted declarations, version constants, sqlite layout and fork wire tags: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
