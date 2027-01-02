#!/usr/bin/env python3
"""Tell CI if the release checks (release_checks.yml) have to run.

Prints `run=true` or `run=false` and appends it to $GITHUB_OUTPUT. A pull request runs them when it
is a release, or when it changes the checks themselves. It is a release when merging it makes
auto-tag.yml publish one: the workspace version is no `-dev` version and has no tag yet. So nobody
has to set a label or to choose a branch name. Every other event, and every doubt, runs them.
"""
import os
import subprocess
import sys
import tomllib
from pathlib import Path

CHECKS = frozenset(
    {
        ".github/workflows/release_checks.yml",
        "scripts/ci-release-checks.py",
        "scripts/setup_dev_environment.sh",
        "scripts/test_run_release_server.sh",
    }
)


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=False, capture_output=True, text=True)


def workspace_version(repo):
    with open(Path(repo, "Cargo.toml"), "rb") as handle:
        version = tomllib.load(handle)["workspace"]["package"]["version"]
    if not isinstance(version, str):
        raise TypeError(f"the version is {version!r}")
    return version


def tag_exists(repo, version):
    found = git(repo, "ls-remote", "--exit-code", "--tags", "origin", f"refs/tags/v{version}")
    # 2: the remote answered and has no such tag.
    if found.returncode not in (0, 2):
        raise OSError(f"git ls-remote: {found.stderr.strip()}")
    return found.returncode == 0


def changes_the_checks(repo):
    """On a pull_request event HEAD is the merge of the pull request, so HEAD^1 is the base."""
    diff = git(repo, "diff", "--no-renames", "--name-only", "HEAD^1", "HEAD")
    if diff.returncode != 0:
        raise OSError(f"git diff: {diff.stderr.strip()}")
    return not CHECKS.isdisjoint(diff.stdout.splitlines())


def decide(event_name, repo="."):
    """Whether to run the checks, and why."""
    if event_name != "pull_request":
        return True, f"event {event_name!r}"
    try:
        version = workspace_version(repo)
        if not version.endswith("-dev") and not tag_exists(repo, version):
            return True, f"this pull request releases {version}"
        if changes_the_checks(repo):
            return True, "this pull request changes the checks"
    except (OSError, KeyError, TypeError, ValueError) as error:
        return True, f"can't tell if this is a release: {error}"
    return False, f"{version} is no new release"


def main():
    run, reason = decide(os.environ.get("GITHUB_EVENT_NAME", ""))
    print(reason, file=sys.stderr)
    line = f"run={str(run).lower()}"
    print(line)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")


if __name__ == "__main__":
    main()
