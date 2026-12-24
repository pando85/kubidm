#!/usr/bin/env python3
"""Cases of ci-docs-only.py. A wrong `true` lets code merge without its tests."""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("ci-docs-only.py")
SPEC = importlib.util.spec_from_file_location("ci_docs_only", SCRIPT)
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)


class PathsTest(unittest.TestCase):
    def test_docs(self):
        self.assertTrue(ci.docs_only(["book/src/a.md"]))
        self.assertTrue(ci.docs_only(["book/src/images/a.png", "book/book.toml", "ROADMAP.md"]))

    def test_mixed_and_unknown(self):
        for path in [
            "server/lib/src/lib.rs",
            "CHANGELOG.md",
            "RELEASE_NOTES.md",
            "README.md",
            "LICENSE.md",
            "NEW.md",
            "pykubidm/README.md",
            "charts/kubidm/README.md",
            "server/core/UI_LAB.md",
            "book",
            "books/a.md",
            "docs/ROADMAP.md",
            ".github/workflows/changes.yml",
        ]:
            with self.subTest(path=path):
                self.assertFalse(ci.docs_only([path]))
                self.assertFalse(ci.docs_only(["book/src/a.md", path]))

    def test_nothing_changed(self):
        self.assertFalse(ci.docs_only([]))


class PullRequestTest(unittest.TestCase):
    """classify() on a repository laid out like a pull_request checkout."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = tmp.name
        self.git("init", "-q", "-b", "base")
        self.commit({"book/src/a.md": "a\n" * 20, "src/lib.rs": "b\n" * 20})

    def git(self, *args):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for who in ("AUTHOR", "COMMITTER"):
            env[f"GIT_{who}_NAME"] = "test"
            env[f"GIT_{who}_EMAIL"] = "test@example.com"
        subprocess.run(["git", "-C", self.repo, *args], check=True, env=env, capture_output=True)

    def commit(self, files, remove=()):
        for name, text in files.items():
            path = Path(self.repo, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        for name in remove:
            Path(self.repo, name).unlink()
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "change")

    def merge(self, files, remove=()):
        self.git("checkout", "-q", "-b", "change")
        self.commit(files, remove)
        self.git("checkout", "-q", "base")
        # The base moved on: its new code is not a change of the pull request.
        self.commit({"other/new.rs": "c\n"})
        self.git("merge", "-q", "--no-ff", "-m", "merge", "change")

    def classify(self, event="pull_request"):
        return ci.classify(event, self.repo)

    def test_docs(self):
        self.merge({"book/src/a.md": "new\n", "book/src/b c\u00e9.md": "new\n"})
        self.assertTrue(self.classify())

    def test_only_pull_requests(self):
        self.merge({"book/src/a.md": "new\n"})
        for event in ["push", "merge_group", "schedule", "workflow_dispatch", ""]:
            with self.subTest(event=event):
                self.assertFalse(self.classify(event))

    def test_mixed(self):
        self.merge({"book/src/a.md": "new\n", "src/lib.rs": "new\n"})
        self.assertFalse(self.classify())

    def test_deleted_code(self):
        self.merge({"book/src/a.md": "new\n"}, remove=["src/lib.rs"])
        self.assertFalse(self.classify())

    def test_rename_of_code_to_docs(self):
        self.merge({"book/src/lib.rs": "b\n" * 20}, remove=["src/lib.rs"])
        self.assertFalse(self.classify())

    def test_empty_diff(self):
        self.merge({})
        self.assertFalse(self.classify())

    def test_not_a_merge_commit(self):
        self.commit({"book/src/a.md": "new\n"})
        self.assertFalse(self.classify())

    def test_not_a_repository(self):
        with tempfile.TemporaryDirectory() as empty:
            self.assertFalse(ci.classify("pull_request", empty))

    def test_output(self):
        self.merge({"book/src/a.md": "new\n"})
        output = Path(self.repo, ".git", "output")
        env = dict(os.environ, GITHUB_EVENT_NAME="pull_request", GITHUB_OUTPUT=str(output))
        subprocess.run(
            [sys.executable, str(SCRIPT.resolve())],
            check=True,
            cwd=self.repo,
            env=env,
            capture_output=True,
        )
        self.assertEqual(output.read_text(encoding="utf-8"), "docs_only=true\n")


class SourceTest(unittest.TestCase):
    def test_no_rust_source_reads_a_docs_path(self):
        files = "|".join(name.replace(".", r"\.") for name in sorted(ci.DOCS_FILES))
        dirs = "|".join(sorted(ci.DOCS_DIRS))
        # A relative path string literal, as include_str! and include_bytes! take it.
        found = subprocess.run(
            ["git", "grep", "-nE", rf'"(\.\./)+({dirs}|({files})")', "--", "*.rs"],
            cwd=SCRIPT.resolve().parent.parent,
            capture_output=True,
            text=True,
            check=False,
        )
        # git grep exits 1 when nothing matches.
        self.assertEqual((found.returncode, found.stdout), (1, ""))


if __name__ == "__main__":
    unittest.main()
