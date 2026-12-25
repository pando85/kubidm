#!/usr/bin/env python3
"""Failure modes of check-extension-level.py."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "guard", Path(__file__).with_name("check-extension-level.py"))
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


def snapshot(level, *fork, upstream=(), schema=(), domain_level=17):
    return {"level": level, "fork": list(fork), "upstream": list(upstream),
            "schema": set(schema), "domain_level": domain_level}


ATTRIBUTE = """
pub static SCHEMA_ATTR_{name}: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {{
        uuid: UUID_SCHEMA_ATTR_{name},
        name: Attribute::{name},
        description: "{description}".to_string(),
        multivalue: {multivalue},
        ..Default::default()
    }});
"""


def attribute(name, multivalue="true", description="What it is, in \\\"words\\\""):
    return ATTRIBUTE.format(name=name, multivalue=multivalue, description=description)


def loaded(*names):
    return "vec![" + "".join(f"\n    SCHEMA_ATTR_{name}.clone()," for name in names) + "\n]"


class ExtensionLevelTest(unittest.TestCase):
    def test_base(self):
        base = snapshot(7, "a")
        self.assertEqual(guard.check_base(base, snapshot(7, "a")), [])
        self.assertEqual(guard.check_base(base, snapshot(8, "a", "b")), [])
        self.assertTrue(guard.check_base(base, snapshot(7, "a", "b")))
        self.assertTrue(guard.check_base(base, snapshot(7)))
        self.assertTrue(guard.check_base(base, snapshot(6, "a")))

    def test_stable(self):
        released = snapshot(7, "a")
        self.assertEqual(guard.check_stable("v1.13.0", released, snapshot(7, "a")), [])
        self.assertTrue(guard.check_stable("v1.13.0", released, snapshot(8, "a")))
        self.assertTrue(guard.check_stable("v1.13.0", released, snapshot(7, "a", "b")))

    def test_stable_upstream(self):
        released = snapshot(7, "a", upstream=["v"], schema=["s"])
        for changed in (snapshot(7, "a", upstream=["v", "w"], schema=["s"]),
                        snapshot(7, "a", schema=["s"]),
                        snapshot(7, "a", upstream=["v"], schema=["s", "t"]),
                        snapshot(7, "a", upstream=["v"], schema=["s"], domain_level=18)):
            self.assertTrue(guard.check_stable("v1.13.0", released, changed))
        # Before a stable release, a sync needs no level.
        self.assertEqual(guard.check_base(released, snapshot(7, "a", upstream=["w"])), [])

    def test_new_series(self):
        released = snapshot(7)
        for version, level, fails in (("1.14.0", 17, True), ("1.14.0-rc.1", 17, True),
                                      ("1.14.0", 16, True), ("1.14.0", 18, False),
                                      ("1.14.0-dev", 17, False)):
            with self.subTest(version=version, level=level):
                errors = guard.check_new_series(
                    "v1.13.2", released, snapshot(8, domain_level=level), version)
                self.assertEqual(bool(errors), fails)

    def test_domain_level(self):
        constants = ("pub const DOMAIN_LEVEL_1_13: DomainVersion = 17;\n"
                     "pub const DOMAIN_TGT_LEVEL: DomainVersion = DOMAIN_LEVEL_1_13;\n")
        self.assertEqual(guard.domain_level(constants), ("DOMAIN_LEVEL_1_13", 17))
        with self.assertRaises(ValueError):
            guard.domain_level(constants.replace("= 17", "= NEW"))

    def test_schema_definitions(self):
        source = attribute("A") + attribute("B")
        base = guard.schema_definitions(source, loaded("A"))
        self.assertEqual(len(base), 1)

        def same(definitions, names=("A",)):
            return guard.schema_definitions(definitions, loaded(*names)) == base

        self.assertTrue(same(attribute("A", description="Other words") + "// a comment\n"))
        self.assertTrue(same(source.replace('"What it is, in \\"words\\"".to_string()',
                                            'String::from(\n"Other words",\n)')))
        self.assertTrue(same(source.replace("\n        multi", " multi")))
        self.assertTrue(same(source.replace("multivalue", "indexed: true,\n        multivalue")))
        self.assertFalse(same(attribute("A", multivalue="false")))
        self.assertFalse(same(source, ("A", "B")))
        self.assertFalse(same(source, ()))

    def test_stable_tags(self):
        tags = ["v1.13.0-rc.1", "v1.13.0-dev", "v1.12.4", "v1.13.2", "v1.13.10", "v1.14.0"]
        self.assertEqual(guard.stable_tags("1.13.0-dev", tags), ["v1.13.10", "v1.13.2"])
        self.assertEqual(guard.stable_tags("1.13.0", ["v1.13.0-rc.1"]), [])
        self.assertEqual(guard.earlier_stable_tags("1.14.1", tags),
                         ["v1.13.10", "v1.13.2", "v1.12.4"])
        self.assertEqual(guard.earlier_stable_tags("1.13.0-rc.5", tags), ["v1.12.4"])


class ReleaseTest(unittest.TestCase):
    """The whole script, in a repository with made-up tags and the real sources."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        root = Path(__file__).resolve().parent.parent
        level_name, self.level = guard.domain_level((root / guard.CONSTANTS).read_text())
        self.schema = (f"{guard.MIGRATION_DATA}/"
                       f"{level_name.replace('DOMAIN_LEVEL_', 'dl_').lower()}/schema.rs")
        for path in (guard.SNAPSHOT, guard.CONSTANTS, self.schema,
                     self.schema.replace("schema.rs", "mod.rs"),
                     f"{guard.MIGRATION_DATA}/system/schema.rs",
                     f"{guard.MIGRATION_DATA}/system/mod.rs"):
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_text((root / path).read_text())
        self.version("1.13.0")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.com", "-c",
                 "commit.gpgsign=false", "commit", "-qm", "release")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True)

    def tag(self, name):
        self.git("-c", "tag.gpgsign=false", "tag", name)

    def version(self, version):
        (self.repo / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{version}"\n')

    def edit(self, path, old, new):
        text = (self.repo / path).read_text()
        self.assertIn(old, text)
        (self.repo / path).write_text(text.replace(old, new, 1))

    def sync(self):
        """An upstream sync that adds a value variant."""
        content = json.loads((self.repo / guard.SNAPSHOT).read_text())
        content["upstream"].append("value DbValueNew::V1")
        (self.repo / guard.SNAPSHOT).write_text(json.dumps(content))

    def run_guard(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        result = subprocess.run(
            [sys.executable, Path(guard.__file__).resolve(), "--base", "HEAD"],
            cwd=self.repo, env=env, text=True, capture_output=True)
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result.returncode, result.stdout + result.stderr

    def test_before_stable(self):
        self.tag("v1.13.0-rc.4")
        self.version("1.13.0-rc.5")
        self.sync()
        self.edit(self.schema, "multivalue: true", "multivalue: false")
        self.assertEqual(self.run_guard()[0], 0)

    def test_unchanged_patch_release(self):
        self.tag("v1.13.0")
        self.version("1.13.1")
        code, output = self.run_guard()
        self.assertEqual(code, 0, output)
        self.assertIn("compared with v1.13.0", output)

    def test_sync_in_patch_release(self):
        self.tag("v1.13.0")
        self.version("1.13.1-dev")
        self.sync()
        code, output = self.run_guard()
        self.assertEqual(code, 1)
        self.assertIn("+ value DbValueNew::V1", output)

    def test_schema_in_patch_release(self):
        self.tag("v1.13.0")
        self.version("1.13.1")
        self.edit(self.schema, "multivalue: true", "multivalue: false")
        self.assertEqual(self.run_guard()[0], 1)

    def test_new_series(self):
        self.tag("v1.13.0")
        self.version("1.14.0")
        self.sync()
        code, output = self.run_guard()
        self.assertEqual(code, 1)
        self.assertIn("starts a new series", output)
        self.edit(guard.CONSTANTS, f": DomainVersion = {self.level};",
                  f": DomainVersion = {self.level + 1};")
        code, output = self.run_guard()
        self.assertEqual(code, 0, output)


if __name__ == "__main__":
    unittest.main()
