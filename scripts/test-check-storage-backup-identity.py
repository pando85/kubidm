#!/usr/bin/env python3
"""Failure-mode tests for check-storage-backup-identity.py."""

import copy
import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("check-storage-backup-identity.py")
spec = importlib.util.spec_from_file_location("backup_identity", SCRIPT)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

DOMAIN = "00000000-0000-0000-0000-00000000d001"
SIGNUP = "00000000-0000-0000-0000-00000000d002"
ADMINS = "00000000-0000-0000-0000-00000000d003"
FORK_GROUP = "00000000-0000-0000-0000-00000000f001"
MARKER = "00000000-0000-0000-0000-00000000f002"
PERSON = "7c1b5c5e-0f3a-4f0e-9a53-3d1e5f0a0001"
STAFF = "7c1b5c5e-0f3a-4f0e-9a53-3d1e5f0a0002"
UUIDS = {"UUID_DOMAIN_INFO": DOMAIN, "UUID_ACCOUNT_SIGNUP_FEATURE": SIGNUP}
REGISTRY = {
    "UUID_SCHEMA_ATTR_FORK": "00000000-0000-0000-0000-00000000f003",
    "UUID_FORK_GROUP": FORK_GROUP,
    "UUID_KUBIDM_EXTENSION_INFO": MARKER,
}
CONSTANTS = """
pub const PATCH_LEVEL_3: u32 = 3;
pub const DOMAIN_LEVEL_1_13: DomainVersion = 17;
pub const DOMAIN_TGT_LEVEL: DomainVersion = DOMAIN_LEVEL_1_13;
#[cfg(test)]
pub const DOMAIN_TGT_PATCH_LEVEL: u32 = 99;
pub const DOMAIN_TGT_PATCH_LEVEL: u32 = PATCH_LEVEL_3;
pub const KUBIDM_EXTENSION_LEVEL_1: KubidmExtensionLevel = 1;
pub const KUBIDM_EXTENSION_TGT_LEVEL: KubidmExtensionLevel = KUBIDM_EXTENSION_LEVEL_1;
"""


def entry(uuid, **attrs):
    return {"ent": {"V3": {"changestate": {}, "attrs": {"uuid": {"US": uuid}, **attrs}}}}


def name(value):
    return {"N8S": value}


def backup(*items):
    return {"entries": list(items)}


UPSTREAM = backup(
    entry(DOMAIN, version={"UI": [16]}, patch_level={"UI": [3]}),
    entry(ADMINS, name=name("idm_admins"), member={"RF": [PERSON]}),
    entry(PERSON, name=name("person"), displayname={"U8": ["Person"]}, memberof={"RF": [ADMINS, STAFF]}),
    entry(STAFF, name=name("staff"), member={"RF": [PERSON]}),
)
FORK = backup(
    entry(DOMAIN, version={"UI": [17]}, patch_level={"UI": [3]}),
    entry(
        ADMINS,
        name=name("idm_admins"),
        description={"U8": ["New text"]},
        member={"RF": [PERSON]},
        last_modified_cid={"CI": [1]},
    ),
    entry(
        PERSON,
        name=name("person"),
        displayname={"U8": ["Person"]},
        memberof={"RF": [ADMINS, FORK_GROUP, STAFF]},
    ),
    entry(STAFF, name=name("staff"), member={"RF": [PERSON]}),
    entry(SIGNUP),
    entry(FORK_GROUP, name=name("fork_group")),
    entry(MARKER, kubidm_extension_level={"UI": [1]}),
)


def attrs(data, uuid):
    return next(e["ent"]["V3"]["attrs"] for e in data["entries"] if e["ent"]["V3"]["attrs"]["uuid"]["US"] == uuid)


def without(data, uuid):
    return backup(*(e for e in data["entries"] if e["ent"]["V3"]["attrs"]["uuid"]["US"] != uuid))


class BackupIdentityTests(unittest.TestCase):
    def check(self, upstream=UPSTREAM, fork=FORK, restarted=None, build=None):
        return guard.check(upstream, fork, REGISTRY, UUIDS, CONSTANTS, restarted, build)

    def assertRejected(self, message, **kwargs):
        errors = self.check(**kwargs)
        self.assertTrue(any(message in error for error in errors), errors)

    def test_complete_conversion_accepted(self):
        restarted = copy.deepcopy(FORK)
        attrs(restarted, ADMINS)["last_modified_cid"] = {"CI": [2]}
        self.assertEqual(self.check(restarted=restarted), [])

    def test_upstream_identity(self):
        self.assertRejected("missing after conversion", fork=without(FORK, ADMINS))
        renamed = copy.deepcopy(FORK)
        attrs(renamed, ADMINS)["name"] = name("kubidm_admins")
        self.assertRejected("changed its name", fork=renamed)
        recycled = copy.deepcopy(FORK)
        attrs(recycled, ADMINS)["class"] = {"I8": ["object", "recycled"]}
        self.assertRejected("missing after conversion", fork=recycled)

    def test_members_kept(self):
        for uuid, attr in ((ADMINS, "member"), (STAFF, "member"), (PERSON, "memberof")):
            with self.subTest(uuid=uuid):
                lost = copy.deepcopy(FORK)
                attrs(lost, uuid)[attr] = {"RF": []}
                self.assertRejected(f"from {attr}", fork=lost)

    def test_operator_data_unchanged(self):
        changed = copy.deepcopy(FORK)
        attrs(changed, PERSON)["displayname"] = {"U8": ["Someone else"]}
        self.assertRejected("changed in the conversion: displayname", fork=changed)
        dropped = copy.deepcopy(FORK)
        del attrs(dropped, PERSON)["displayname"]
        self.assertRejected("changed in the conversion: displayname", fork=dropped)

    def test_development_taint(self):
        tainted, untainted = copy.deepcopy(FORK), copy.deepcopy(FORK)
        attrs(tainted, DOMAIN)["domain_development_taint"] = {"BO": [True]}
        attrs(untainted, DOMAIN)["domain_development_taint"] = {"BO": [False]}
        self.assertEqual(self.check(fork=untainted, build="stable"), [])
        self.assertEqual(self.check(fork=tainted, build="pre-release"), [])
        # Without a stored value, a release repeats the migration at its next start.
        for fork in (FORK, tainted):
            self.assertRejected("development taint", fork=fork, build="stable")
        for fork in (FORK, untainted):
            self.assertRejected("development taint", fork=fork, build="pre-release")

    def test_signup_required(self):
        self.assertRejected("account signup", fork=without(FORK, SIGNUP))

    def test_backup_code_order(self):
        def with_codes(source, *codes):
            changed = copy.deepcopy(source)
            attrs(changed, PERSON)["primary_credential"] = {"CR": [{"d": {"code_set": [*codes]}}]}
            return changed

        source = with_codes(UPSTREAM, "a", "b")
        self.assertEqual(self.check(upstream=source, fork=with_codes(FORK, "b", "a")), [])
        self.assertRejected(
            "primary_credential", upstream=source, fork=with_codes(FORK, "a")
        )

    def test_legacy_crypto(self):
        legacy = copy.deepcopy(UPSTREAM)
        attrs(legacy, STAFF)["oauth2_jwt_legacy_crypto_enable"] = {"BO": [True]}
        for algorithm, accepted in ((-257, True), (-7, False), (None, False)):
            with self.subTest(algorithm=algorithm):
                fork = copy.deepcopy(FORK)
                if algorithm is not None:
                    attrs(fork, STAFF)["oauth2_id_token_algorithm"] = {"AA": algorithm}
                if accepted:
                    self.assertEqual(self.check(upstream=legacy, fork=fork), [])
                else:
                    self.assertRejected(
                        "oauth2_id_token_algorithm", upstream=legacy, fork=fork
                    )

    def test_domain_levels(self):
        for attr in ("version", "patch_level"):
            with self.subTest(attr=attr):
                stale = copy.deepcopy(FORK)
                attrs(stale, DOMAIN)[attr] = {"UI": [16 if attr == "version" else 99]}
                self.assertRejected(f"domain {attr}", fork=stale)

    def test_fork_builtins(self):
        self.assertRejected("UUID_FORK_GROUP is missing", fork=without(FORK, FORK_GROUP))
        taken = backup(*UPSTREAM["entries"], entry(FORK_GROUP))
        self.assertRejected("already exists upstream", upstream=taken)

    def test_extension_level(self):
        self.assertRejected("extension level", fork=without(FORK, MARKER))
        stale = copy.deepcopy(FORK)
        attrs(stale, MARKER)["kubidm_extension_level"] = {"UI": [0]}
        self.assertRejected("extension level", fork=stale)

    def test_restart_stability(self):
        self.assertRejected("appeared or disappeared", restarted=without(FORK, SIGNUP))
        changed = copy.deepcopy(FORK)
        attrs(changed, ADMINS)["member"] = {"RF": ["x"]}
        errors = self.check(restarted=changed)
        self.assertEqual(errors, [f"entry {ADMINS} changed across a restart: member"])


if __name__ == "__main__":
    unittest.main()
