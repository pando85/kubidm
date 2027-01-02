#!/usr/bin/env python3
"""Cases of ci-release-checks.py. A wrong `false` lets a release out without its checks."""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("ci-release-checks.py")
WORKFLOW = SCRIPT.resolve().parent.parent / ".github" / "workflows" / "release_checks.yml"
SPEC = importlib.util.spec_from_file_location("ci_release_checks", SCRIPT)
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)


def manifest(version):
    return f'[workspace.package]\nversion = "{version}"\n'


class DecideTest(unittest.TestCase):
    """decide() on a repository laid out like a pull_request checkout."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.remote = str(Path(tmp.name, "remote"))
        self.repo = str(Path(tmp.name, "repo"))
        for path in (self.remote, self.repo):
            subprocess.run(["git", "init", "-q", "-b", "base", path], check=True)
        self.git("remote", "add", "origin", self.remote)
        self.commit({"Cargo.toml": manifest("1.13.0-dev"), "src/lib.rs": "a\n"})

    def git(self, *args, repo=None):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for who in ("AUTHOR", "COMMITTER"):
            env[f"GIT_{who}_NAME"] = "test"
            env[f"GIT_{who}_EMAIL"] = "test@example.com"
        subprocess.run(
            ["git", "-C", repo or self.repo, *args], check=True, env=env, capture_output=True
        )

    def commit(self, files):
        for name, text in files.items():
            path = Path(self.repo, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "change")

    def merge(self, files):
        self.git("checkout", "-q", "-b", "change")
        self.commit(files)
        self.git("checkout", "-q", "base")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "change")

    def release(self, version):
        """Give the remote the tag of a release."""
        self.git("commit", "-q", "--allow-empty", "-m", "release", repo=self.remote)
        self.git("tag", f"v{version}", repo=self.remote)

    def run_checks(self, event="pull_request"):
        return ci.decide(event, self.repo)[0]

    def test_release(self):
        for version in ["1.13.0", "1.13.1", "1.14.0-rc.1"]:
            with self.subTest(version=version):
                self.merge({"Cargo.toml": manifest(version)})
                self.assertTrue(self.run_checks())
                self.git("branch", "-D", "change")

    def test_a_prefix_of_a_tag_is_another_release(self):
        self.release("1.13.0-rc.10")
        self.merge({"Cargo.toml": manifest("1.13.0-rc.1")})
        self.assertTrue(self.run_checks())

    def test_other_change_of_the_manifest(self):
        self.merge({"Cargo.toml": manifest("1.13.0-dev") + "# new\n", "CHANGELOG.md": "new\n"})
        self.assertFalse(self.run_checks())

    def test_after_a_release(self):
        # The version on master stays the released one until development starts again.
        self.release("1.13.0")
        self.commit({"Cargo.toml": manifest("1.13.0")})
        self.merge({"CHANGELOG.md": "new\n"})
        self.assertFalse(self.run_checks())

    def test_changed_checks(self):
        for path in sorted(ci.CHECKS):
            with self.subTest(path=path):
                self.merge({path: f"{path}\n"})
                self.assertTrue(self.run_checks())
                self.git("branch", "-D", "change")

    def test_other_events(self):
        self.merge({"src/lib.rs": "new\n"})
        for event in ["schedule", "workflow_dispatch", ""]:
            with self.subTest(event=event):
                self.assertTrue(self.run_checks(event))

    def test_doubt(self):
        self.merge({"Cargo.toml": "not a manifest\n"})
        self.assertTrue(self.run_checks())
        self.commit({"Cargo.toml": '[workspace.package]\nversion.workspace = "x"\n'})
        self.assertTrue(self.run_checks())
        self.commit({"Cargo.toml": '[package]\nname = "x"\n'})
        self.assertTrue(self.run_checks())

    def test_remote_that_does_not_answer(self):
        self.merge({"Cargo.toml": manifest("1.13.0")})
        self.release("1.13.0")
        self.assertFalse(self.run_checks())
        self.git("remote", "set-url", "origin", self.remote + "-gone")
        self.assertTrue(self.run_checks())

    def test_checkout_without_the_base(self):
        shallow = str(Path(self.remote).with_name("shallow"))
        url = Path(self.repo).as_uri()
        subprocess.run(["git", "clone", "-q", "--depth=1", url, shallow], check=True)
        self.assertTrue(ci.decide("pull_request", shallow)[0])

    def test_output(self):
        self.merge({"src/lib.rs": "new\n"})
        output = Path(self.repo, ".git", "output")
        env = dict(os.environ, GITHUB_EVENT_NAME="pull_request", GITHUB_OUTPUT=str(output))
        subprocess.run(
            [sys.executable, str(SCRIPT.resolve())],
            check=True,
            cwd=self.repo,
            env=env,
            capture_output=True,
        )
        self.assertEqual(output.read_text(encoding="utf-8"), "run=false\n")


class WorkflowTest(unittest.TestCase):
    def test_paths(self):
        # A release changes the first two. Without the others, a change of the checks would not
        # start the workflow.
        text = WORKFLOW.read_text(encoding="utf-8")
        listed = text.split("    paths:\n", 1)[1].split("\n\n", 1)[0]
        paths = {line.strip().removeprefix("- ").strip('"') for line in listed.splitlines()}
        self.assertEqual({"Cargo.toml", "CHANGELOG.md"} | ci.CHECKS, paths)

    def test_a_doubt_runs_the_checks(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        condition = "    if: ${{ !cancelled() && needs.decide.outputs.run != 'false' }}\n"
        self.assertEqual(2, text.count(condition))
        self.assertNotIn("continue-on-error: true\n    strategy", text)


if __name__ == "__main__":
    unittest.main()
