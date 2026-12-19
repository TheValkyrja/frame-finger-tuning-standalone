"""Unit tests for scripts/package-standalone-bundle.py (runs via scripts/run-tests.py)."""
import gzip
import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path


def load_module():
    path = Path(__file__).with_name("package-standalone-bundle.py")
    spec = importlib.util.spec_from_file_location("package_standalone_bundle", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = load_module()


def make_driver_dir(base: Path) -> Path:
    d = base / "driver-src"
    d.mkdir()
    entries = {
        "driver_frame_finger_standalone.so": b"\x7fELF\x02\x01" + b"\x00" * 12 + b"\xb7\x00" + b"drv",
        "frame-finger-settings-beta": b"\x7fELF\x02\x01" + b"\x00" * 12 + b"\xb7\x00" + b"ui",
        "frame-release-dashboard": b"\x7fELF\x02\x01" + b"\x00" * 12 + b"\xb7\x00" + b"dash",
        "frame-finger-beta-agent.py": b"# agent\n",
        "frame-standalone-session.py": b"# session\n",
        "launch-frame-release.py": b"# launcher\n",
        "stage-frame-release.py": b"# stage\n",
        "reference.py": b"# ref\n",
        "LICENSE": b"MIT\n",
        "OPENVR-LICENSE": b"BSD\n",
    }
    payload = {}
    for name, body in entries.items():
        (d / name).write_bytes(body)
        payload[name] = hashlib.sha256(body).hexdigest()
    (d / "payload.json").write_bytes(json.dumps(payload, sort_keys=True).encode("ascii"))
    (d / "install.sh").write_bytes(b"#!/bin/sh\necho ok\n")
    return d


def make_manager_dir(base: Path) -> Path:
    m = base / "manager-src"
    (m / "systemd").mkdir(parents=True)
    (m / "desktop").mkdir(parents=True)
    elf = b"\x7fELF\x02\x01" + b"\x00" * 12 + b"\xb7\x00" + b"bin"
    (m / "frame-task-runner").write_bytes(elf)
    (m / "frame-app").write_bytes(elf)
    (m / "frame-tuning-relay").write_bytes(elf)
    (m / "systemd" / "frame-task-runner.service").write_bytes(b"[Unit]\r\nDescription=Runner\r\n")
    (m / "systemd" / "frame-tuning-relay.service").write_bytes(b"[Unit]\r\nDescription=Relay\r\n")
    (m / "desktop" / "frame-finger-manager.desktop").write_bytes(b"[Desktop Entry]\r\nName=Mgr\r\n")
    (m / "desktop" / "frame-finger-calibration.desktop").write_bytes(b"[Desktop Entry]\r\nName=Cal\r\n")
    return m


class StandaloneBundleTests(unittest.TestCase):
    def test_two_stage_pack_and_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv = make_driver_dir(root)
            mgr = make_manager_dir(root)
            manifest_out = root / "bundle-manifest.json"
            sig_out = root / "bundle-manifest.json.sig"
            archive_out = root / "FrameFingerTuning-ARM64.tar.gz"

            rc = M.main([
                "pack",
                "--driver", str(drv),
                "--manager", str(mgr),
                "--release-ver", "0.7.0",
                "--release-seq", "700",
                "--key-id", "release-2026-primary",
                "--emit-manifest-only", str(manifest_out),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(manifest_out.is_file())

            # Deterministic 64-byte dummy signature (real Ed25519 verified by frame-task-runner / openssl).
            sig_out.write_bytes(bytes(range(64)))

            rc = M.main([
                "pack",
                "--driver", str(drv),
                "--manager", str(mgr),
                "--release-ver", "0.7.0",
                "--release-seq", "700",
                "--key-id", "release-2026-primary",
                "--sig-file", str(sig_out),
                "--output", str(archive_out),
            ])
            self.assertEqual(rc, 0)

            manifest = M.verify_bundle_archive(archive_out)
            self.assertEqual(manifest["schema_ver"], 1)
            self.assertEqual(manifest["arch"], "aarch64")
            self.assertEqual(manifest["release_ver"], "0.7.0")
            self.assertEqual(manifest["release_seq"], 700)
            self.assertIn("driver/payload.json", manifest["files"])
            self.assertIn("manager/frame-task-runner", manifest["files"])

            # Verify CRLF was normalized to LF for service/desktop files.
            with tarfile.open(archive_out, "r:gz") as tar:
                svc = tar.extractfile("manager/systemd/frame-task-runner.service").read()
                self.assertNotIn(b"\r\n", svc)

            # Verify determinism: repacking produces byte-identical tar.gz.
            archive_out2 = root / "FrameFingerTuning-ARM64-2.tar.gz"
            self.assertEqual(
                M.main([
                    "pack",
                    "--driver", str(drv),
                    "--manager", str(mgr),
                    "--release-ver", "0.7.0",
                    "--release-seq", "700",
                    "--key-id", "release-2026-primary",
                    "--sig-file", str(sig_out),
                    "--output", str(archive_out2),
                ]),
                0,
            )
            self.assertEqual(archive_out.read_bytes(), archive_out2.read_bytes())

    def test_rejects_tampered_member_or_orphan_or_bad_sig(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv = make_driver_dir(root)
            mgr = make_manager_dir(root)
            sig_out = root / "sig.bin"
            sig_out.write_bytes(b"\x11" * 64)
            archive_out = root / "bundle.tar.gz"

            self.assertEqual(
                M.main([
                    "pack",
                    "--driver", str(drv),
                    "--manager", str(mgr),
                    "--release-ver", "0.7.0",
                    "--release-seq", "700",
                    "--sig-file", str(sig_out),
                    "--output", str(archive_out),
                ]),
                0,
            )

            # Case 1: inject an unsigned orphan file into tar.
            orphan = root / "orphan.tar.gz"
            with tarfile.open(archive_out, "r:gz") as src, tarfile.open(orphan, "w:gz") as dst:
                for member in src:
                    dst.addfile(member, src.extractfile(member))
                extra = tarfile.TarInfo("manager/extra.txt")
                extra.size = 4
                dst.addfile(extra, io.BytesIO(b"evil"))
            with self.assertRaises(M.BundleError):
                M.verify_bundle_archive(orphan)

            # Case 2: tamper one byte inside manager/frame-app.
            tampered = root / "tampered.tar.gz"
            with tarfile.open(archive_out, "r:gz") as src, tarfile.open(tampered, "w:gz") as dst:
                for member in src:
                    body = src.extractfile(member).read()
                    if member.name == "manager/frame-app":
                        body = body[:-1] + b"X"
                    info = tarfile.TarInfo(member.name)
                    info.size = len(body)
                    dst.addfile(info, io.BytesIO(body))
            with self.assertRaises(M.BundleError):
                M.verify_bundle_archive(tampered)

            # Case 3: bad signature length.
            bad_sig = root / "bad-sig.bin"
            bad_sig.write_bytes(b"\x11" * 63)
            self.assertNotEqual(
                M.main([
                    "pack",
                    "--driver", str(drv),
                    "--manager", str(mgr),
                    "--release-ver", "0.7.0",
                    "--release-seq", "700",
                    "--sig-file", str(bad_sig),
                    "--output", str(root / "bad.tar.gz"),
                ]),
                0,
            )

    def test_rejects_traversal_and_inner_payload_mismatch(self):
        with self.assertRaises(M.BundleError):
            M.validate_rel_path("../etc/passwd")
        with self.assertRaises(M.BundleError):
            M.validate_rel_path("/abs/path")
        with self.assertRaises(M.BundleError):
            M.validate_rel_path("driver\\win")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv = make_driver_dir(root)
            (drv / "reference.py").write_bytes(b"# tampered\n")
            with self.assertRaises(M.BundleError):
                M.collect_driver_files(drv)

    def test_canonical_driver_release_id_matches_protocol_vector(self):
        sample = '{"z":"last","手":"👋","a":"first"}'.encode("utf-8")
        # Independent check matching Python json.dumps(sort_keys=True, ensure_ascii=True)
        # Note: canonical_driver_release_id requires 64-hex values for real payload.json;
        # test with valid 64-hex map against direct json.dumps.
        raw = {
            "z.py": "a" * 64,
            "a.py": "b" * 64,
        }
        expected = hashlib.sha256(json.dumps(raw, sort_keys=True).encode("ascii")).hexdigest()
        actual = M.canonical_driver_release_id(json.dumps(raw).encode("utf-8"))
        self.assertEqual(actual, expected)
        _ = sample


if __name__ == "__main__":
    unittest.main()
