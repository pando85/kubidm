#!/usr/bin/env python3
"""Tell CI if a pull request changes nothing but documentation.

Prints `docs_only=true` or `docs_only=false` and appends it to $GITHUB_OUTPUT. The workflows skip
their heavy jobs only for `true`, so every doubt must end in `false`: any event other than a pull
request, a checkout that isn't the pull request's merge commit, an empty diff or an unknown path.
"""
import os
import subprocess
import sys

# No build, test or release reads anything below these directories.
DOCS_DIRS = ("book/",)
# Root files that no build, test or release reads. CHANGELOG.md, RELEASE_NOTES.md, README.md and
# LICENSE.md are not here on purpose: the release workflows read them.
DOCS_FILES = frozenset(
    {"AGENTS.md", "CODE_OF_CONDUCT.md", "CONTRIBUTORS.md", "ROADMAP.md", "SECURITY.md"}
)


def is_docs(path):
    return path in DOCS_FILES or path.startswith(DOCS_DIRS)


def docs_only(paths):
    return bool(paths) and all(is_docs(path) for path in paths)


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, *args], check=True, capture_output=True
    ).stdout


def changed_paths(repo):
    """The paths a pull request changes.

    On a pull_request event HEAD is the merge of the pull request into its base branch, so HEAD^1
    is the base. --no-renames lists both sides of a rename.
    """
    git(repo, "rev-parse", "--verify", "--quiet", "HEAD^2")
    out = git(repo, "diff", "--no-renames", "--name-only", "-z", "HEAD^1", "HEAD")
    return [os.fsdecode(path) for path in out.split(b"\0") if path]


def classify(event_name, repo="."):
    if event_name != "pull_request":
        print(f"Event {event_name!r}: run everything", file=sys.stderr)
        return False
    try:
        paths = changed_paths(repo)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"Can't list the changed files, run everything: {error}", file=sys.stderr)
        return False
    for path in paths:
        print(f"{'docs' if is_docs(path) else 'code'}: {path!r}", file=sys.stderr)
    return docs_only(paths)


def main():
    line = f"docs_only={str(classify(os.environ.get('GITHUB_EVENT_NAME', ''))).lower()}"
    print(line)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")


if __name__ == "__main__":
    main()
