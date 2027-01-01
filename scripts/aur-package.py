#!/usr/bin/env python3
"""Make the Kubidm packages of the AUR.

    aur-package.py pkgbuild PACKAGE TAG DIR [--pkgrel N]
    aur-package.py select TAG < releases.json

`pkgbuild` fills in platform/arch/PACKAGE/PKGBUILD.in for the release TAG and writes DIR/PKGBUILD, and
the .install file of the package next to it, if it has one. It takes the checksums from the sources of
the package, which it downloads to DIR under the names that makepkg gives them. A file that is already
there is used as it is, so CI can try files that no release has.

`select` reads the releases, as `gh release list --json tagName,isPrerelease` prints them, and prints
`publish=true` if the AUR has to get TAG, and `publish=false` if not. Release candidates go to the AUR
only while there is no stable release. An older release never replaces a newer one.
"""
import argparse
import hashlib
import json
import re
import shutil
import sys
import urllib.request
from pathlib import Path

REPOSITORY = "https://github.com/pando85/kubidm"
TEMPLATES = Path(__file__).resolve().parent.parent / "platform" / "arch"
TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?")
STAGES = {"alpha": 0, "beta": 1, "rc": 2, None: 3}
PACKAGES = ("kubidm-clients", "kubidm-clients-bin", "kubidm-unixd-clients", "kubidm-unixd-clients-bin")
# The file of platform/arch that the PKGBUILD names in "install=".
INSTALL_FILES = {"kubidm-unixd-clients": "kubidm-unixd.install", "kubidm-unixd-clients-bin": "kubidm-unixd.install"}


def parse(tag):
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError(f"{tag!r} is not vX.Y.Z or vX.Y.Z-(alpha|beta|rc).N")
    return match.groups()


def pkgver(tag):
    """pacman allows no "-" in a version, and sorts 1.13.0rc5 before 1.13.0."""
    major, minor, patch, stage, number = parse(tag)
    return f"{major}.{minor}.{patch}{stage or ''}{number or ''}"


def order(tag):
    major, minor, patch, stage, number = parse(tag)
    return int(major), int(minor), int(patch), STAGES[stage], int(number or 0)


def select(tag, releases):
    """Whether the AUR gets `tag`, and why."""
    published = {r["tagName"]: r["isPrerelease"] for r in releases if TAG.fullmatch(r["tagName"])}
    if tag not in published:
        raise ValueError(f"there is no published release {tag!r}")
    stable = [name for name, prerelease in published.items() if not prerelease]
    newest = max(stable or published, key=order)
    if tag == newest:
        return True, f"{tag} is the newest {'stable release' if stable else 'release candidate'}"
    return False, f"the AUR keeps {newest}, which {tag} must not replace"


def sources(package, tag):
    """The placeholder, the file name for makepkg and the address of each source."""
    version = tag[1:]
    if package in ("kubidm-clients", "kubidm-unixd-clients"):
        return [("@SHA256@", f"kubidm-{pkgver(tag)}.tar.gz", f"{REPOSITORY}/archive/refs/tags/{tag}.tar.gz")]
    if package == "kubidm-clients-bin":
        names = [(f"@SHA256_{arch.upper()}@", f"kubidm-{version}-{arch}-unknown-linux-gnu.tar.gz")
                 for arch in ("x86_64", "aarch64")]
    else:
        # The Debian packages of the release. The Release workflow writes "-" for the "~" in their names.
        names = [(f"@SHA256_{key}_{arch.upper()}@", f"{deb}_{version}-1_{debarch}.deb")
                 for arch, debarch in (("x86_64", "amd64"), ("aarch64", "arm64"))
                 for key, deb in (("UNIXD", "kubidm-unixd"), ("PAM", "libpam-kubidm"), ("NSS", "libnss-kubidm"))]
    return [(placeholder, name, f"{REPOSITORY}/releases/download/{tag}/{name}") for placeholder, name in names]


def checksum(path, url):
    if not path.exists():
        print(f"Downloading {url}", file=sys.stderr)
        partial = path.with_name(path.name + ".part")
        urllib.request.urlretrieve(url, partial)
        partial.rename(path)
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def pkgbuild(package, tag, directory, pkgrel=1):
    if pkgrel < 1:
        raise ValueError("pkgrel starts at 1")
    values = {"@PKGVER@": pkgver(tag), "@PKGREL@": str(pkgrel), "@VERSION@": tag[1:]}
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for placeholder, name, url in sources(package, tag):
        values[placeholder] = checksum(directory / name, url)
    text = (TEMPLATES / package / "PKGBUILD.in").read_text(encoding="utf-8")
    for placeholder, value in values.items():
        text = text.replace(placeholder, value)
    left = re.findall(r"@[A-Z0-9_]+@", text)
    if left:
        raise ValueError(f"nothing fills in {', '.join(left)}")
    (directory / "PKGBUILD").write_text(text, encoding="utf-8")
    if package in INSTALL_FILES:
        shutil.copyfile(TEMPLATES / INSTALL_FILES[package], directory / INSTALL_FILES[package])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("pkgbuild")
    command.add_argument("package", choices=PACKAGES)
    command.add_argument("tag")
    command.add_argument("directory")
    command.add_argument("--pkgrel", type=int, default=1)
    command = commands.add_parser("select")
    command.add_argument("tag")
    args = parser.parse_args()
    try:
        if args.command == "pkgbuild":
            pkgbuild(args.package, args.tag, args.directory, args.pkgrel)
        else:
            publish, reason = select(args.tag, json.load(sys.stdin))
            print(f"::notice::{reason}", file=sys.stderr)
            print(f"publish={str(publish).lower()}")
    except ValueError as error:
        sys.exit(f"::error::{error}")


if __name__ == "__main__":
    main()
