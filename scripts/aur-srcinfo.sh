#!/bin/bash
# Write DIR/.SRCINFO from DIR/PKGBUILD, with makepkg of Arch Linux. makepkg also wants the
# DIR/*.install files that the PKGBUILD names.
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

files=(PKGBUILD)
for file in "$1"/*.install; do
  if [ -f "${file}" ]; then
    files+=("$(basename "${file}")")
  fi
done

# Not pinned: Arch Linux is a rolling release. makepkg does not run as root.
tar -C "$1" -cf - "${files[@]}" |
  docker run --rm --interactive --network none --user nobody archlinux:base-devel \
    sh -c 'cd "$(mktemp -d)" && tar -xf - && makepkg --printsrcinfo' > "$1/.SRCINFO"
