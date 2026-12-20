#!/usr/bin/env python3
"""Build and verify the layered v2.0 FrameFingerTuning-ARM64.tar.gz bundle.

Produces the exact layout frozen in Astra_taskbook/00-SHARED-CONTRACTS.md:
  - bundle-manifest.json
  - bundle-manifest.json.sig (64-byte raw Ed25519 signature over exact manifest bytes)
  - driver/*  (legacy driver payload preserved verbatim, including payload.json)
  - manager/* (frame-task-runner, frame-app, frame-tuning-relay, systemd/, desktop/)

Supports two offline signing workflows:
  1. Two-stage air-gapped signing:
       --emit-manifest-only <manifest.json>   -> sign offline -> --sig-file <manifest.json.sig>
  2. Direct command signing (e.g. openssl pkeyutl):
       --sign-key <ed25519-private.pem>
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

PROJECT = "TheValkyrja/frame-finger-tuning-standalone"
ARCH = "aarch64"
SCHEMA_VER = 1
SIGNATURE_LEN = 64
MAX_ARCHIVE_BYTES = 64 << 20
MAX_TOTAL_BYTES = 128 << 20
MAX_ENTRIES = 256
MAX_FILE_BYTES = 48 << 20

LEGACY_DRIVER_EXECUTABLES = {
    "driver_frame_finger_standalone.so",
    "frame-finger-settings-beta",
    "frame-release-dashboard",
    "install.sh",
}
MANAGER_REQUIRED_FILES = {
    "manager/frame-task-runner",
    "manager/frame-app",
    "manager/frame-tuning-relay",
    "manager/systemd/frame-task-runner.service",
    "manager/systemd/frame-tuning-relay.service",
    "manager/desktop/frame-finger-manager.desktop",
    "manager/desktop/frame-finger-calibration.desktop",
}
MANAGER_EXECUTABLES = {
    "manager/frame-task-runner",
    "manager/frame-app",
    "manager/frame-tuning-relay",
}
TEXT_LF_SUFFIXES = (".py", ".sh", ".json", ".md", ".service", ".desktop", ".txt")


class BundleError(ValueError):
    """Raised when bundle inputs, manifest, or archive violate contract bounds."""


def validate_rel_path(path: str) -> str:
    if not path or "\\" in path or "\x00" in path or ":" in path or ".." in path:
        raise BundleError(f"Unsafe path: {path!r}")
    parts = path.split("/")
    if any(part in ("", ".") for part in parts):
        raise BundleError(f"Non-canonical path: {path!r}")
    return "/".join(parts)


def validate_release_ver(ver: str) -> str:
    parts = ver.split(".")
    if len(parts) != 3 or not all(p.isascii() and p.isdigit() for p in parts):
        raise BundleError(f"Invalid release_ver (expected MAJOR.MINOR.PATCH): {ver!r}")
    return ver


def canonical_driver_release_id(payload_bytes: bytes) -> str:
    try:
        parsed = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BundleError("driver/payload.json is not valid UTF-8 JSON") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise BundleError("driver/payload.json must be a non-empty object")
    for name, digest in parsed.items():
        if not isinstance(name, str) or not isinstance(digest, str):
            raise BundleError("driver/payload.json entries must map string -> string")
        if Path(name).name != name or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise BundleError(f"Invalid driver/payload.json entry: {name!r}")
    canonical = json.dumps(parsed, sort_keys=True, ensure_ascii=True).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def collect_driver_files(driver_source: Path) -> dict[str, tuple[bytes, int]]:
    entries: dict[str, tuple[bytes, int]] = {}
    if driver_source.is_dir():
        for child in sorted(driver_source.iterdir()):
            if child.is_symlink() or not child.is_file():
                raise BundleError(f"Driver source contains non-regular entry: {child}")
            rel = validate_rel_path(f"driver/{child.name}")
            mode = 0o755 if child.name in LEGACY_DRIVER_EXECUTABLES else 0o644
            entries[rel] = (child.read_bytes(), mode)
    elif driver_source.is_file():
        with tarfile.open(driver_source, "r:gz") as tar:
            for member in tar:
                if member.isdir():
                    continue
                if not member.isfile() or member.issparse():
                    raise BundleError(f"Unsafe member in driver archive: {member.name}")
                base = PurePosixPath(member.name).name
                if base != member.name:
                    raise BundleError(f"Driver archive must be flat: {member.name}")
                rel = validate_rel_path(f"driver/{base}")
                if rel in entries:
                    raise BundleError(f"Duplicate driver entry: {rel}")
                stream = tar.extractfile(member)
                if stream is None:
                    raise BundleError(f"Unreadable driver member: {member.name}")
                mode = 0o755 if base in LEGACY_DRIVER_EXECUTABLES else 0o644
                entries[rel] = (stream.read(), mode)
    else:
        raise BundleError(f"Driver source does not exist: {driver_source}")

    payload_entry = entries.get("driver/payload.json")
    if payload_entry is None:
        raise BundleError("Driver source missing payload.json")
    payload = json.loads(payload_entry[0].decode("utf-8"))
    for name, expected_hash in payload.items():
        key = f"driver/{name}"
        if key not in entries:
            raise BundleError(f"Driver payload member missing from source: {name}")
        actual = hashlib.sha256(entries[key][0]).hexdigest()
        if actual != expected_hash:
            raise BundleError(f"Driver payload SHA-256 mismatch for {name}")
    return entries


def collect_manager_files(manager_dir: Path) -> dict[str, tuple[bytes, int]]:
    if not manager_dir.is_dir() or manager_dir.is_symlink():
        raise BundleError(f"Manager directory invalid: {manager_dir}")
    entries: dict[str, tuple[bytes, int]] = {}
    for root, dirs, files in os.walk(manager_dir):
        dirs.sort()
        files.sort()
        root_path = Path(root)
        for d in dirs:
            if (root_path / d).is_symlink():
                raise BundleError(f"Symlink directory not allowed in manager dir: {d}")
        for f in files:
            full = root_path / f
            if full.is_symlink() or not full.is_file():
                raise BundleError(f"Non-regular file not allowed in manager dir: {full}")
            rel_sub = full.relative_to(manager_dir).as_posix()
            rel = validate_rel_path(f"manager/{rel_sub}")
            data = full.read_bytes()
            if rel.endswith(TEXT_LF_SUFFIXES):
                data = data.replace(b"\r\n", b"\n")
            mode = 0o755 if rel in MANAGER_EXECUTABLES else 0o644
            entries[rel] = (data, mode)

    missing = sorted(MANAGER_REQUIRED_FILES - set(entries))
    if missing:
        raise BundleError(f"Manager directory missing required files: {', '.join(missing)}")
    return entries


def build_manifest(
    files: dict[str, tuple[bytes, int]],
    release_ver: str,
    release_seq: int,
    key_id: str,
) -> tuple[dict, bytes]:
    validate_release_ver(release_ver)
    if release_seq < 0:
        raise BundleError("release_seq must be non-negative")
    if not key_id or any(c.isspace() for c in key_id):
        raise BundleError(f"Invalid key_id: {key_id!r}")
    if not files or len(files) + 2 > MAX_ENTRIES:
        raise BundleError(f"File count out of bounds: {len(files)}")

    driver_payload = files.get("driver/payload.json")
    if driver_payload is None:
        raise BundleError("Missing driver/payload.json")
    driver_release_id = canonical_driver_release_id(driver_payload[0])

    manifest_files = {}
    total_bytes = 0
    for rel in sorted(files):
        validate_rel_path(rel)
        if not (rel.startswith("driver/") or rel.startswith("manager/")):
            raise BundleError(f"File must live under driver/ or manager/: {rel}")
        data, mode = files[rel]
        size = len(data)
        if size > MAX_FILE_BYTES:
            raise BundleError(f"File exceeds MAX_FILE_BYTES: {rel}")
        if mode > 0o777:
            raise BundleError(f"Invalid file mode for {rel}: {oct(mode)}")
        total_bytes += size
        manifest_files[rel] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": size,
            "mode": mode,
        }

    if total_bytes > MAX_TOTAL_BYTES:
        raise BundleError(f"Total unpacked size exceeds MAX_TOTAL_BYTES: {total_bytes}")

    manifest = {
        "schema_ver": SCHEMA_VER,
        "project": PROJECT,
        "release_ver": release_ver,
        "release_seq": release_seq,
        "arch": ARCH,
        "driver_release_id": driver_release_id,
        "total_bytes": total_bytes,
        "key_id": key_id,
        "files": manifest_files,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=False) + "\n").encode("utf-8")
    return manifest, manifest_bytes


def sign_with_openssl(manifest_bytes: bytes, private_key_pem: Path) -> bytes:
    with tempfile.TemporaryDirectory(prefix="frame-sign-") as tmp:
        tmp_dir = Path(tmp)
        msg = tmp_dir / "bundle-manifest.json"
        sig = tmp_dir / "bundle-manifest.json.sig"
        msg.write_bytes(manifest_bytes)
        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(private_key_pem),
                "-rawin",
                "-in",
                str(msg),
                "-out",
                str(sig),
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise BundleError(
                f"openssl Ed25519 signing failed (rc={result.returncode}): "
                f"{result.stderr.decode(errors='replace').strip()}"
            )
        signature = sig.read_bytes()
        if len(signature) != SIGNATURE_LEN:
            raise BundleError(f"Unexpected signature length: {len(signature)} (expected 64)")
        return signature


def write_deterministic_bundle(
    output: Path,
    manifest_bytes: bytes,
    signature_bytes: bytes,
    files: dict[str, tuple[bytes, int]],
) -> str:
    if len(signature_bytes) != SIGNATURE_LEN:
        raise BundleError(f"Signature must be exactly {SIGNATURE_LEN} bytes")

    output.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            ordered = [
                ("bundle-manifest.json", manifest_bytes, 0o644),
                ("bundle-manifest.json.sig", signature_bytes, 0o644),
                *((rel, files[rel][0], files[rel][1]) for rel in sorted(files)),
            ]
            for name, data, mode in ordered:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = mode
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                tar.addfile(info, io.BytesIO(data))

    archive_bytes = buf.getvalue()
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise BundleError(f"Compressed archive exceeds MAX_ARCHIVE_BYTES: {len(archive_bytes)}")
    output.write_bytes(archive_bytes)
    return hashlib.sha256(archive_bytes).hexdigest()


def verify_bundle_archive(archive: Path, public_key_pem: Path | None = None) -> dict:
    if not archive.is_file() or archive.is_symlink():
        raise BundleError(f"Archive path invalid: {archive}")
    archive_size = archive.stat().st_size
    if archive_size == 0 or archive_size > MAX_ARCHIVE_BYTES:
        raise BundleError(f"Archive size out of bounds: {archive_size}")

    seen: set[str] = set()
    extracted: dict[str, bytes] = {}
    total_unpacked = 0

    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            norm = validate_rel_path(member.name)
            if member.issparse() or not (member.isfile() or member.isdir()):
                raise BundleError(f"Unsafe tar member type: {member.name}")
            if norm in seen:
                raise BundleError(f"Duplicate tar member: {norm}")
            seen.add(norm)
            if len(seen) > MAX_ENTRIES:
                raise BundleError("Archive exceeds MAX_ENTRIES")
            if member.isfile():
                if member.size > MAX_FILE_BYTES:
                    raise BundleError(f"Archive file exceeds MAX_FILE_BYTES: {norm}")
                total_unpacked += member.size
                if total_unpacked > MAX_TOTAL_BYTES:
                    raise BundleError("Archive exceeds MAX_TOTAL_BYTES")
                stream = tar.extractfile(member)
                if stream is None:
                    raise BundleError(f"Cannot read tar member: {norm}")
                extracted[norm] = stream.read()

    if "bundle-manifest.json" not in extracted or "bundle-manifest.json.sig" not in extracted:
        raise BundleError("Archive missing bundle-manifest.json or bundle-manifest.json.sig")

    manifest_bytes = extracted.pop("bundle-manifest.json")
    sig_bytes = extracted.pop("bundle-manifest.json.sig")
    if len(sig_bytes) != SIGNATURE_LEN:
        raise BundleError(f"Signature must be {SIGNATURE_LEN} bytes, got {len(sig_bytes)}")

    if public_key_pem is not None:
        with tempfile.TemporaryDirectory(prefix="frame-verify-") as tmp:
            tmp_dir = Path(tmp)
            msg = tmp_dir / "bundle-manifest.json"
            sig = tmp_dir / "bundle-manifest.json.sig"
            msg.write_bytes(manifest_bytes)
            sig.write_bytes(sig_bytes)
            result = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(public_key_pem),
                    "-rawin",
                    "-in",
                    str(msg),
                    "-sigfile",
                    str(sig),
                ],
                capture_output=True,
                check=False,
            )
            if result.returncode != 0:
                raise BundleError("Ed25519 signature verification failed")

    # Reject duplicate JSON keys via object_pairs_hook.
    def strict_pairs(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise BundleError(f"Duplicate JSON key in manifest: {k}")
            out[k] = v
        return out

    manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=strict_pairs)
    if manifest.get("schema_ver") != SCHEMA_VER or manifest.get("arch") != ARCH:
        raise BundleError("Unsupported schema_ver or arch")
    if manifest.get("project") != PROJECT:
        raise BundleError("Unexpected project identifier")
    validate_release_ver(str(manifest.get("release_ver", "")))

    files_map = manifest.get("files")
    if not isinstance(files_map, dict) or set(files_map) != set(extracted):
        raise BundleError("Archive file set does not match bundle-manifest.json exactly")

    total = 0
    for rel, meta in files_map.items():
        validate_rel_path(rel)
        if not (rel.startswith("driver/") or rel.startswith("manager/")):
            raise BundleError(f"Manifest entry outside driver/ or manager/: {rel}")
        data = extracted[rel]
        if len(data) != meta.get("size") or hashlib.sha256(data).hexdigest() != meta.get("sha256"):
            raise BundleError(f"Integrity mismatch for {rel}")
        total += len(data)

    if total != manifest.get("total_bytes"):
        raise BundleError("Manifest total_bytes mismatch")

    if "driver/payload.json" not in extracted:
        raise BundleError("Missing driver/payload.json")
    actual_driver_id = canonical_driver_release_id(extracted["driver/payload.json"])
    if actual_driver_id != manifest.get("driver_release_id"):
        raise BundleError("driver_release_id mismatch with driver/payload.json")

    payload = json.loads(extracted["driver/payload.json"].decode("utf-8"))
    for name, expected_hash in payload.items():
        key = f"driver/{name}"
        if key not in extracted or hashlib.sha256(extracted[key]).hexdigest() != expected_hash:
            raise BundleError(f"Inner driver/payload.json mismatch for {name}")

    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack", help="Build a layered FrameFingerTuning-ARM64.tar.gz")
    p_pack.add_argument("--driver", type=Path, required=True, help="Legacy driver base.tar.gz or directory")
    p_pack.add_argument("--manager", type=Path, required=True, help="Manager payload directory")
    p_pack.add_argument("--release-ver", required=True, help="Semantic version MAJOR.MINOR.PATCH")
    p_pack.add_argument("--release-seq", type=int, required=True, help="Monotonic release sequence number")
    p_pack.add_argument("--key-id", default="release-2026-primary")
    p_pack.add_argument("--emit-manifest-only", type=Path, help="Write bundle-manifest.json for offline signing and exit")
    p_pack.add_argument("--sig-file", type=Path, help="Precomputed 64-byte Ed25519 signature over bundle-manifest.json")
    p_pack.add_argument("--sign-key", type=Path, help="Ed25519 private key PEM (signed via openssl pkeyutl)")
    p_pack.add_argument("--output", type=Path, help="Output FrameFingerTuning-ARM64.tar.gz path")

    p_verify = sub.add_parser("verify", help="Verify a layered FrameFingerTuning-ARM64.tar.gz")
    p_verify.add_argument("archive", type=Path)
    p_verify.add_argument("--pub-key", type=Path, required=True, help="Trusted Ed25519 public key PEM for openssl verification")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "verify":
            manifest = verify_bundle_archive(args.archive, args.pub_key)
            print(
                f"OK release={manifest['release_ver']} seq={manifest['release_seq']} "
                f"driver_id={manifest['driver_release_id'][:12]} files={len(manifest['files'])}"
            )
            return 0

        files = {}
        files.update(collect_driver_files(args.driver))
        files.update(collect_manager_files(args.manager))
        _, manifest_bytes = build_manifest(files, args.release_ver, args.release_seq, args.key_id)

        if args.emit_manifest_only:
            args.emit_manifest_only.parent.mkdir(parents=True, exist_ok=True)
            args.emit_manifest_only.write_bytes(manifest_bytes)
            print(f"Wrote manifest ({len(manifest_bytes)} bytes) to {args.emit_manifest_only}")
            return 0

        if not args.output:
            raise BundleError("--output is required unless --emit-manifest-only is used")
        if bool(args.sig_file) == bool(args.sign_key):
            raise BundleError("Provide exactly one of --sig-file or --sign-key")

        sig = args.sig_file.read_bytes() if args.sig_file else sign_with_openssl(manifest_bytes, args.sign_key)
        archive_sha = write_deterministic_bundle(args.output, manifest_bytes, sig, files)
        print(f"{archive_sha}  {args.output}")
        return 0
    except BundleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())