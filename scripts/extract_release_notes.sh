#!/usr/bin/env bash
# Print the release notes for a version, taken from the matching CHANGELOG.md section, falling
# back to RELEASE_NOTES.md.
#
# Usage: scripts/extract_release_notes.sh X.Y.Z[-pre]
#
# A section starts at the first Markdown heading that mentions the version, for example
# `## [v1.13.0] - 2027-01-01` (CHANGELOG.md) or `### 2027-01-01 - Kubidm 1.13.0`
# (RELEASE_NOTES.md), and ends at the next heading of the same or a higher level. Fails if no
# non-empty section is found, so a release can never be published without notes.
set -euo pipefail

version="${1:?usage: $0 <version>}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Escape the version for use in an awk regular expression.
version_re="$(printf '%s' "${version}" | sed 's/[][\.*^$+?(){}|/]/\\&/g')"

extract() {
    local file="$1"
    [ -f "${file}" ] || return 0
    VERSION_RE="${version_re}" awk '
        BEGIN { ver = ENVIRON["VERSION_RE"] }
        function level(line) { match(line, /^#+/); return RLENGTH }
        /^#+[ \t]/ {
            if (found && level($0) <= found_level) { exit }
            if (!found && $0 ~ ("(^|[^0-9A-Za-z.])v?" ver "([^0-9A-Za-z.-]|$)")) {
                found = 1; found_level = level($0); next
            }
        }
        found { print }
    ' "${file}"
}

trim() {
    # Drop leading and trailing blank lines.
    sed -e '/./,$!d' | tac | sed -e '/./,$!d' | tac
}

notes="$(extract "${repo_root}/CHANGELOG.md" | trim)"
if [ -z "${notes}" ]; then
    notes="$(extract "${repo_root}/RELEASE_NOTES.md" | trim)"
fi

if [ -z "${notes}" ]; then
    echo "error: no release notes for ${version} in CHANGELOG.md or RELEASE_NOTES.md" >&2
    exit 1
fi

printf '%s\n' "${notes}"
