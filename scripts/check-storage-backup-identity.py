#!/usr/bin/env python3
"""Check built-in identity in a converted backup against the upstream source backup.

Both inputs are uncompressed `database backup` JSON files. The converted backup must:
- keep every live upstream entry with the same UUID and name;
- keep every group member and membership of those entries (more may be added);
- leave every other attribute of the entries that upstream did not ship as it was. No client
  may use the converted server before the backup: a sign-in alone changes its account. The
  one intended change is that the upgrade to domain level 1.13 replaces the legacy crypto
  flag of an OAuth2 client with the algorithm that it stands for;
- contain the upstream account signup entry;
- be at the compiled domain target and patch level;
- contain every fork-owned, non-retired registry entry (schema is in memory only),
  none of which may already exist upstream;
- record the compiled Kubidm extension level;
- with --build, carry the development taint if a pre-release converted it, and have it
  stored as false if a stable release did. Without a stored value, the next start of a
  stable release takes it for the database of an early release candidate.

With --restarted, a backup taken after a further restart must hold the same entries
and values; only modification metadata may change. Values are never printed.
"""

import argparse
import json
import re
import sys
from pathlib import Path

# Change metadata, refreshed when an unchanged built-in is rewritten on start up.
VOLATILE_ATTRS = {"last_modified_cid"}
MEMBER_ATTRS = ("member", "directmemberof", "memberof")
BUILTIN_PREFIX = "00000000-0000-0000-0000-"
# The COSE number of the algorithm.
RS256 = -257
DEAD_CLASSES = {"tombstone", "recycled"}


def uuid_constants(source):
    return dict(re.findall(r'pub const (\w+): Uuid =\s*uuid!\("([0-9a-f-]+)"\)', source))


def int_constant(source, name, seen=()):
    """Resolve a production (not cfg(test)) integer constant defined by literal or alias."""
    if name in seen:
        raise ValueError(f"constant cycle at {name}")
    pattern = rf"^(#\[cfg\(test\)\]\s*\n)?pub const {name}\s*:\s*\w+\s*=\s*(\w+);"
    for match in re.finditer(pattern, source, re.M):
        if match.group(1):
            continue
        value = match.group(2)
        return int(value) if value.isdigit() else int_constant(source, value, (*seen, name))
    raise ValueError(f"constant {name} not found")


def entries(backup):
    result = {}
    for entry in backup["entries"]:
        attrs = unordered(entry["ent"]["V3"]["attrs"])
        result[attrs["uuid"]["US"]] = attrs
    return result


def classes(attrs):
    return set(attrs.get("class", {}).get("I8", []))


def live(attrs):
    return attrs is not None and not classes(attrs) & DEAD_CLASSES


def unordered(value):
    """Sort the backup codes, which are a set that the server writes in any order."""
    if isinstance(value, dict):
        return {
            key: sorted(item) if key == "code_set" else unordered(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [unordered(item) for item in value]
    return value


def upgraded(attrs):
    """The attributes as the upgrade to domain level 1.13 leaves them."""
    attrs = dict(attrs)
    if attrs.pop("oauth2_jwt_legacy_crypto_enable", None) == {"BO": [True]}:
        attrs["oauth2_id_token_algorithm"] = {"AA": RS256}
    return attrs


def references(attrs, name):
    return set(attrs.get(name, {}).get("RF", []))


def check(upstream, fork, registry, uuids, constants, restarted=None, build=None):
    errors = []
    up, conv = entries(upstream), entries(fork)

    for uuid, attrs in sorted(up.items()):
        if not live(attrs):
            continue
        if not live(conv.get(uuid)):
            errors.append(f"upstream entry {uuid} is missing after conversion")
        elif attrs.get("name") != conv[uuid].get("name"):
            errors.append(f"upstream entry {uuid} changed its name")
        else:
            for attr in MEMBER_ATTRS:
                for lost in sorted(references(attrs, attr) - references(conv[uuid], attr)):
                    errors.append(f"upstream entry {uuid} lost {lost} from {attr}")
            if not uuid.startswith(BUILTIN_PREFIX):
                want, got = upgraded(attrs), conv[uuid]
                changed = sorted(
                    attr
                    for attr in (want.keys() | got.keys()) - VOLATILE_ATTRS - set(MEMBER_ATTRS)
                    if want.get(attr) != got.get(attr)
                )
                if changed:
                    errors.append(f"entry {uuid} changed in the conversion: {', '.join(changed)}")

    signup = uuids["UUID_ACCOUNT_SIGNUP_FEATURE"]
    if not live(conv.get(signup)):
        errors.append("account signup entry is missing after conversion")

    domain = conv.get(uuids["UUID_DOMAIN_INFO"], {})
    for attr, constant, tag in (
        ("version", "DOMAIN_TGT_LEVEL", "UI"),
        ("patch_level", "DOMAIN_TGT_PATCH_LEVEL", "UI"),
    ):
        expected = [int_constant(constants, constant)]
        if domain.get(attr, {}).get(tag) != expected:
            errors.append(f"domain {attr} is {domain.get(attr)}, expected {expected}")

    if build is not None:
        taint = domain.get("domain_development_taint", {}).get("BO")
        if taint != [build == "pre-release"]:
            errors.append(f"development taint is {taint} after conversion by a {build} build")

    for name, uuid in sorted(registry.items()):
        # Schema is in memory only; a retired entry ({"uuid", "retired"}) is no
        # longer installed.
        if name.startswith("UUID_SCHEMA_") or not isinstance(uuid, str):
            continue
        if uuid in up:
            errors.append(f"fork registry UUID {name} already exists upstream")
        if not live(conv.get(uuid)):
            errors.append(f"fork built-in {name} is missing")

    marker = conv.get(registry["UUID_KUBIDM_EXTENSION_INFO"], {})
    level = marker.get("kubidm_extension_level", {}).get("UI")
    expected = [int_constant(constants, "KUBIDM_EXTENSION_TGT_LEVEL")]
    if level != expected:
        errors.append(f"Kubidm extension level is {level}, expected {expected}")

    if restarted is not None:
        after = entries(restarted)
        for uuid in sorted(conv.keys() | after.keys()):
            if uuid not in conv or uuid not in after:
                errors.append(f"entry {uuid} appeared or disappeared across a restart")
                continue
            names = conv[uuid].keys() | after[uuid].keys()
            changed = sorted(
                attr
                for attr in names - VOLATILE_ATTRS
                if conv[uuid].get(attr) != after[uuid].get(attr)
            )
            if changed:
                errors.append(f"entry {uuid} changed across a restart: {', '.join(changed)}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--fork", type=Path, required=True)
    parser.add_argument("--restarted", type=Path)
    parser.add_argument("--build", choices=("stable", "pre-release"))
    parser.add_argument("--registry", type=Path, default=Path("scripts/kubidm-uuid-registry.json"))
    parser.add_argument("--uuids", type=Path, default=Path("server/lib/src/constants/uuids.rs"))
    parser.add_argument("--constants", type=Path, default=Path("server/lib/src/constants/mod.rs"))
    args = parser.parse_args()
    errors = check(
        json.loads(args.upstream.read_text()),
        json.loads(args.fork.read_text()),
        json.loads(args.registry.read_text()),
        uuid_constants(args.uuids.read_text()),
        args.constants.read_text(),
        json.loads(args.restarted.read_text()) if args.restarted else None,
        args.build,
    )
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Built-in identity, fork built-ins and extension level: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
