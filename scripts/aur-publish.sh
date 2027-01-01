#!/bin/bash
# Push DIR/PKGBUILD, DIR/.SRCINFO and DIR/*.install to the branch master of the AUR repository REMOTE, such as
# ssh://aur@aur.archlinux.org/kubidm-clients.git. Nothing is pushed when nothing changed, and a push
# never overwrites what the repository has.
#
#   aur-publish.sh REMOTE DIR MESSAGE
#
# AUR_USERNAME and AUR_EMAIL name the author of the commit, AUR_SSH_PRIVATE_KEY is the SSH key. The
# server must have one of the host keys in aur-known-hosts, next to this script.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 REMOTE DIR MESSAGE" >&2
  exit 2
fi
remote="$1"
dir="$(cd "$2" && pwd)"
message="$3"
: "${AUR_USERNAME:?}" "${AUR_EMAIL:?}" "${AUR_SSH_PRIVATE_KEY:?}"
known_hosts="$(cd "$(dirname "$0")" && pwd)/aur-known-hosts"

# Only this user can read the key. It is removed however the script ends.
umask 077
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
printf '%s\n' "${AUR_SSH_PRIVATE_KEY}" > "${work}/key"
unset AUR_SSH_PRIVATE_KEY

# No configuration, agent or known host of the machine.
export GIT_SSH_COMMAND="ssh -F /dev/null -i '${work}/key' -o IdentitiesOnly=yes -o IdentityAgent=none \
-o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile='${known_hosts}' \
-o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no"

git clone --quiet "${remote}" "${work}/repository"
cd "${work}/repository"

# The AUR takes only master. A new package is an empty repository, where git would start the branch
# that init.defaultBranch names.
if git rev-parse --verify --quiet refs/remotes/origin/master > /dev/null; then
  git checkout --quiet -B master refs/remotes/origin/master
else
  git symbolic-ref HEAD refs/heads/master
fi

files=(PKGBUILD .SRCINFO)
# The files that "install=" of a PKGBUILD names.
for file in "${dir}"/*.install; do
  if [ -f "${file}" ]; then
    files+=("$(basename "${file}")")
  fi
done
for file in "${files[@]}"; do
  cp "${dir}/${file}" .
done
git add --force "${files[@]}"
if git diff --cached --quiet; then
  echo "The repository has these files already. Nothing to push."
  exit 0
fi
git -c user.name="${AUR_USERNAME}" -c user.email="${AUR_EMAIL}" commit --quiet --message "${message}"
git push origin HEAD:refs/heads/master
