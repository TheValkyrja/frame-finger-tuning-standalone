"""Exercise the real shell entry point and its private staging directory."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

INSTALL = Path(__file__).with_name("install-frame-standalone.sh")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux installer")
class StandaloneBootstrap(unittest.TestCase):
    def test_invalid_digest_before_platform_probe(self):
        for bad in (None, "", "  ", "f" * 63, "g" * 64, "0" * 65):
            with self.subTest(digest=bad):
                args = ["sh", INSTALL, "--bundle", "never-open"]
                if bad is not None:
                    args.extend(["--sha256", bad])
                result = subprocess.run(args, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"--sha256", result.stderr)

    def test_runner_exit_and_cleanup(self):
        # Replace only the device eligibility checks in memory. Never execute
        # a binary from the archive or use the real user's installed runner.
        script = INSTALL.read_text()
        start = script.index('case "$(uname')
        script = script[:start] + script[script.index("umask 077", start):]
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            stage = home / "staging"
            stage.mkdir()
            archive = home / "test bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                for name, body in (
                    ("bundle-manifest.json", b"{}"),
                    ("bundle-manifest.json.sig", bytes(64)),
                    ("manager/frame-task-runner", b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\0"),
                ):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(body)
                    tar.addfile(entry, io.BytesIO(body))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            runner = home / ".local/share/frame-finger-release/manager/current/frame-task-runner"
            runner.parent.mkdir(parents=True)
            runner.write_text('#!/bin/sh\nset -eu\ntest -f "$3"\necho called\nexit "$STATUS"\n')
            runner.chmod(0o700)
            for supplied, status in (("0" * 64, 0), (digest, 17), (digest, 0)):
                env = dict(os.environ, HOME=tmp, TMPDIR=str(stage), STATUS=str(status))
                result = subprocess.run(
                    ["sh", "-c", script, "test", "--bundle", archive, "--sha256", supplied],
                    env=env, capture_output=True, timeout=10,
                )
                self.assertEqual(list(stage.iterdir()), [])
                if supplied != digest:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(b"called", result.stdout)
                else:
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertIn(b"called", result.stdout)
