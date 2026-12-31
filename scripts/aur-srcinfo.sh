#!/bin/bash
# Write DIR/.SRCINFO from DIR/PKGBUILD, with makepkg of Arch Linux.
#
#   aur-srcinfo.sh DIR
#
# makepkg runs the PKGBUILD to read it, so it gets a container with no network, no files and no
# secrets of the machine.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 DIR" >&2
  exit 2
fi

# Not pinned: Arch Linux is a rolling release. makepkg does not run as root.
docker run --rm --interactive --network none --user nobody archlinux:base-devel \
  sh -c 'cd "$(mktemp -d)" && cat > PKGBUILD && makepkg --printsrcinfo' \
  < "$1/PKGBUILD" > "$1/.SRCINFO"
