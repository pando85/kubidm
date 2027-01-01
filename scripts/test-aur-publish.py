#!/usr/bin/env python3
"""Cases of aur-publish.sh and aur-known-hosts.

A local bare repository stands in for the AUR, and a fake `ssh` for the connection to it, so there is
no network and no secret.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
PUBLISH = SCRIPTS / "aur-publish.sh"
KNOWN_HOSTS = SCRIPTS / "aur-known-hosts"
REMOTE = "ssh://aur@aur.archlinux.org/kubidm-clients.git"
KEY = "not a real key\nof two lines"
# As https://aur.archlinux.org publishes them.
FINGERPRINTS = {
    "SHA256:RFzBCUItH9LZS0cKB5UE6ceAYhBD5C8GeOBip8Z11+4",
    "SHA256:uTa/0PndEgPZTf76e1DFqXKJEXKsn7m9ivhLQtzGOCI",
    "SHA256:5s5cIyReIfNNVGRFdDbe3hdYiI5OelHGpw2rOUud3Q8",
}
# It notes how it was called, and runs the git command of the server on the local repository.
FAKE_SSH = """\
    import json, os, shlex, stat, sys
    args = sys.argv[1:]
    key = args[args.index("-i") + 1]
    command = shlex.split(args[-1])[0]
    with open(key) as handle:
        content = handle.read()
    call = {"args": args, "command": command, "key": content, "mode": stat.S_IMODE(os.stat(key).st_mode),
            "secret_in_environment": "AUR_SSH_PRIVATE_KEY" in os.environ}
    with open(os.environ["FAKE_SSH_LOG"], "a") as log:
        log.write(json.dumps(call) + "\\n")
    os.execvp(command, [command, os.environ["FAKE_SSH_REPOSITORY"]])
"""


class KnownHostsTest(unittest.TestCase):
    def test_only_the_published_keys_of_the_aur(self):
        output = subprocess.run(["ssh-keygen", "-l", "-f", str(KNOWN_HOSTS)], check=True, capture_output=True,
                                text=True).stdout
        self.assertEqual({line.split()[1] for line in output.splitlines()}, FINGERPRINTS)
        for line in KNOWN_HOSTS.read_text(encoding="utf-8").splitlines():
            if not line.startswith("#"):
                self.assertEqual(line.split()[0], "aur.archlinux.org")


class PublishTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ("bin", "tmp", "package"):
            (self.root / name).mkdir()
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(f"#!{sys.executable}\n{textwrap.dedent(FAKE_SSH)}", encoding="utf-8")
        ssh.chmod(0o755)
        # A git that would start "main" in an empty repository.
        config = self.root / "gitconfig"
        config.write_text("[init]\n\tdefaultBranch = main\n", encoding="utf-8")
        self.environment = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
        self.environment.update(
            PATH=f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}",
            TMPDIR=str(self.root / "tmp"),
            GIT_CONFIG_GLOBAL=str(config),
            GIT_CONFIG_NOSYSTEM="1",
            FAKE_SSH_LOG=str(self.root / "ssh.log"),
            FAKE_SSH_REPOSITORY=str(self.root / "aur.git"),
        )
        self.git("init", "--quiet", "--bare", str(self.root / "aur.git"), repository=None)

    def git(self, *args, repository="aur.git"):
        command = ["git"] + (["--git-dir", str(self.root / repository)] if repository else []) + list(args)
        return subprocess.run(command, check=True, capture_output=True, text=True, env=self.environment).stdout

    def publish(self, version, message, install=None, **environment):
        package = self.root / "package"
        (package / "PKGBUILD").write_text(f"pkgver={version}\n", encoding="utf-8")
        (package / ".SRCINFO").write_text(f"\tpkgver = {version}\n", encoding="utf-8")
        if install:
            (package / "kubidm.install").write_text(install, encoding="utf-8")
        # Not a file of the AUR repository.
        (package / "kubidm.tar.gz").write_text("source", encoding="utf-8")
        secrets = {"AUR_USERNAME": "Packager", "AUR_EMAIL": "packager@example.com", "AUR_SSH_PRIVATE_KEY": KEY}
        result = subprocess.run([str(PUBLISH), REMOTE, str(package), message], capture_output=True, text=True,
                                env={**self.environment, **secrets, **environment}, cwd=self.root, timeout=60)
        self.assertNotIn("not a real key", result.stdout + result.stderr)
        self.assertEqual(os.listdir(self.root / "tmp"), [], "the key is still there")
        return result

    def calls(self):
        log = self.root / "ssh.log"
        calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        log.unlink()
        return calls

    def branches(self):
        return self.git("for-each-ref", "--format=%(refname)").split()

    def history(self):
        return self.git("log", "--format=%an <%ae>|%cn <%ce>|%s", "refs/heads/master").splitlines()

    def test_first_push_update_and_no_change(self):
        author = "Packager <packager@example.com>"
        first = f"{author}|{author}|Update to v1.0.0"
        second = f"{author}|{author}|Update to v1.0.1"

        result = self.publish("1.0.0", "Update to v1.0.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.branches(), ["refs/heads/master"])
        self.assertEqual(self.history(), [first])
        self.assertEqual(self.git("ls-tree", "--name-only", "master").split(), [".SRCINFO", "PKGBUILD"])
        self.calls()

        result = self.publish("1.0.1", "Update to v1.0.1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.history(), [second, first])
        self.assertEqual(self.git("show", "master:PKGBUILD"), "pkgver=1.0.1\n")
        self.calls()

        head = self.git("rev-parse", "master")
        result = self.publish("1.0.1", "Update to v1.0.1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Nothing to push", result.stdout)
        self.assertEqual(self.git("rev-parse", "master"), head)
        self.assertEqual([call["command"] for call in self.calls()], ["git-upload-pack"])

    def test_install_file(self):
        result = self.publish("1.0.0", "Update to v1.0.0", install="post_install() { :; }\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("ls-tree", "--name-only", "master").split(),
                         [".SRCINFO", "PKGBUILD", "kubidm.install"])
        # A change of that file alone is pushed too.
        result = self.publish("1.0.0", "Update to v1.0.0", install="post_upgrade() { :; }\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("show", "master:kubidm.install"), "post_upgrade() { :; }\n")

    def test_connection(self):
        result = self.publish("1.0.0", "Update to v1.0.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertEqual([call["command"] for call in calls], ["git-upload-pack", "git-receive-pack"])
        for call in calls:
            self.assertEqual(call["mode"], 0o600)
            self.assertEqual(call["key"], KEY + "\n")
            self.assertFalse(call["secret_in_environment"])
            self.assertIn("aur@aur.archlinux.org", call["args"])
            for option in ("StrictHostKeyChecking=yes", f"UserKnownHostsFile={KNOWN_HOSTS}",
                           "GlobalKnownHostsFile=/dev/null", "IdentityAgent=none", "IdentitiesOnly=yes"):
                self.assertIn(option, call["args"])
        # The real ssh understands the options. -G only prints the configuration.
        options = calls[0]["args"][:-1]
        subprocess.run([shutil.which("ssh"), "-G", *options], check=True, capture_output=True)

    def test_rejected_push(self):
        hook = self.root / "aur.git" / "hooks" / "pre-receive"
        hook.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        hook.chmod(0o755)
        self.assertNotEqual(self.publish("1.0.0", "Update to v1.0.0").returncode, 0)
        self.assertEqual(self.branches(), [])

    def test_missing_secret(self):
        self.assertNotEqual(self.publish("1.0.0", "Update", AUR_SSH_PRIVATE_KEY="").returncode, 0)
        self.assertFalse((self.root / "ssh.log").exists())


if __name__ == "__main__":
    unittest.main()
