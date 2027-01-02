#!/usr/bin/env python3
"""Cases of aur-package.py."""
import hashlib
import importlib.util
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "aur", Path(__file__).with_name("aur-package.py"))
aur = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(aur)


def releases(*tags):
    return [{"tagName": tag, "isPrerelease": "-" in tag} for tag in tags]


class VersionTest(unittest.TestCase):
    OLDEST_FIRST = [
        "v1.12.4", "v1.13.0-alpha.1", "v1.13.0-beta.1", "v1.13.0-rc.5", "v1.13.0-rc.10", "v1.13.0",
        "v1.13.1-rc.1", "v1.13.1",
    ]

    def test_pkgver(self):
        self.assertEqual(aur.pkgver("v1.13.0-rc.5"), "1.13.0rc5")
        self.assertEqual(aur.pkgver("v1.13.0"), "1.13.0")

    def test_other_tags(self):
        for tag in ("1.13.0", "v1.13", "v1.13.0-dev", "v1.13.0-rc", "v1.13.0-rc.1.1", "v1.13.0\n"):
            with self.assertRaises(ValueError, msg=tag):
                aur.pkgver(tag)

    def test_order(self):
        self.assertEqual(sorted(self.OLDEST_FIRST, key=aur.order), self.OLDEST_FIRST)

    @unittest.skipUnless(shutil.which("vercmp"), "needs pacman")
    def test_pacman_agrees(self):
        versions = [aur.pkgver(tag) for tag in self.OLDEST_FIRST]
        for older, newer in zip(versions, versions[1:]):
            result = subprocess.run(["vercmp", older, newer], check=True, capture_output=True, text=True)
            self.assertEqual(result.stdout.strip(), "-1", f"{older} {newer}")


class SelectTest(unittest.TestCase):
    def check(self, tag, tags, expected):
        self.assertEqual(aur.select(tag, releases(*tags))[0], expected, f"{tag} of {tags}")

    def test_candidates_while_there_is_no_stable_release(self):
        self.check("v1.13.0-rc.10", ["v1.13.0-rc.9", "v1.13.0-rc.10"], True)
        self.check("v1.13.0-rc.9", ["v1.13.0-rc.9", "v1.13.0-rc.10"], False)

    def test_no_candidates_after_a_stable_release(self):
        tags = ["v1.13.0-rc.5", "v1.13.0", "v1.14.0-rc.1"]
        self.check("v1.13.0", tags, True)
        self.check("v1.14.0-rc.1", tags, False)

    def test_patch_of_an_old_series(self):
        self.check("v1.13.1", ["v1.14.0", "v1.13.1"], False)

    def test_unknown_release(self):
        with self.assertRaises(ValueError):
            aur.select("v1.13.0", releases("v1.13.0-rc.5"))


class PkgbuildTest(unittest.TestCase):
    def make(self, package, names, pkgrel=1):
        with tempfile.TemporaryDirectory() as directory:
            # The files are there, so nothing is downloaded.
            for name in names:
                Path(directory, name).write_bytes(name.encode())
            aur.pkgbuild(package, "v1.13.0-rc.5", directory, pkgrel)
            path = Path(directory, "PKGBUILD")
            subprocess.run(["bash", "-n", str(path)], check=True)
            text = path.read_text(encoding="utf-8")
            # The file that "install=" names is next to the PKGBUILD.
            install = re.findall(r"^install=(.*)$", text, re.MULTILINE)
            self.assertEqual(install, [path.name for path in Path(directory).glob("*.install")])
            for name in install:
                subprocess.run(["bash", "-n", str(Path(directory, name))], check=True)
        self.assertIn(f"pkgver=1.13.0rc5\npkgrel={pkgrel}\n_version=1.13.0-rc.5\n", text)
        for name in names:
            self.assertIn(hashlib.sha256(name.encode()).hexdigest(), text)
        self.assertNotIn("SKIP", text)

    def test_from_source(self):
        self.make("kubidm-clients", ["kubidm-1.13.0rc5.tar.gz"])

    def test_from_release_binaries(self):
        self.make("kubidm-clients-bin", [
            "kubidm-1.13.0-rc.5-x86_64-unknown-linux-gnu.tar.gz",
            "kubidm-1.13.0-rc.5-aarch64-unknown-linux-gnu.tar.gz",
        ], pkgrel=2)

    def test_unix_integration_from_source(self):
        self.make("kubidm-unixd-clients", ["kubidm-1.13.0rc5.tar.gz"])

    def test_unix_integration_from_debian_packages(self):
        self.make("kubidm-unixd-clients-bin", [
            f"{deb}_1.13.0-rc.5-1_{arch}.deb"
            for deb in ("kubidm-unixd", "libpam-kubidm", "libnss-kubidm")
            for arch in ("amd64", "arm64")
        ])

    def test_checksums_in_the_order_of_the_sources(self):
        # makepkg pairs each source with the checksum at the same place.
        with tempfile.TemporaryDirectory() as directory:
            for _, name, _ in aur.sources("kubidm-unixd-clients-bin", "v1.13.0"):
                Path(directory, name).write_bytes(name.encode())
            aur.pkgbuild("kubidm-unixd-clients-bin", "v1.13.0", directory)
            script = 'source "$1/PKGBUILD"; cd "$1"; for a in x86_64 aarch64; do ' \
                'declare -n s=source_$a h=sha256sums_$a; for i in "${!s[@]}"; do ' \
                'echo "${h[i]}  ${s[i]##*/}"; done; done | sha256sum -c'
            result = subprocess.run(["bash", "-c", script, "bash", directory], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.count(": OK"), 6, result.stdout)


if __name__ == "__main__":
    unittest.main()
