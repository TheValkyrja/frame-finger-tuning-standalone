#!/bin/sh
# Standalone Steam Frame installer (Channel B: no PC / no USB / pure standalone).
# Supports either a local FrameFingerTuning-ARM64.tar.gz or an explicit HTTPS URL.
# All signature verification and transactional deployment are performed by frame-task-runner.
set -eu

usage() {
    cat >&2 <<'EOF'
Usage:
  sh install-frame-standalone.sh --bundle <path/to/FrameFingerTuning-ARM64.tar.gz> --sha256 <64-hex> [--allow-stream-interrupt] [--no-restart]
  sh install-frame-standalone.sh --url <https-url> --sha256 <64-hex> [--allow-stream-interrupt] [--no-restart]
EOF
    exit 2
}

bundle_path=""
bundle_url=""
expected_sha=""
allow_stream=0
no_restart=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bundle)
            [ "$#" -ge 2 ] || usage
            bundle_path="$2"
            shift 2
            ;;
        --url)
            [ "$#" -ge 2 ] || usage
            bundle_url="$2"
            shift 2
            ;;
        --sha256)
            [ "$#" -ge 2 ] || usage
            expected_sha="$2"
            shift 2
            ;;
        --allow-stream-interrupt)
            allow_stream=1
            shift
            ;;
        --no-restart)
            no_restart=1
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage
            ;;
    esac
done

if [ -n "$bundle_path" ] && [ -n "$bundle_url" ]; then
    echo "Specify either --bundle or --url, not both." >&2
    exit 2
fi
if [ -z "$bundle_path" ] && [ -z "$bundle_url" ]; then
    usage
fi
if [ -n "$bundle_url" ]; then
    case "$bundle_url" in
        https://*) ;;
        *) echo "HTTPS URL is required." >&2; exit 2 ;;
    esac
    if [ -z "$expected_sha" ]; then
        echo "--sha256 is required when downloading via --url." >&2
        exit 2
    fi
fi

case "$expected_sha" in
    *[!0-9a-fA-F]*|'') echo "Provide --sha256 from an independent trusted release channel." >&2; exit 2 ;;
esac
if [ "${#expected_sha}" -ne 64 ]; then
    echo "Invalid --sha256 length." >&2
    exit 2
fi

case "$(uname -s):$(uname -m)" in
    Linux:aarch64) ;;
    *) echo "Steam Frame Linux ARM64 is required." >&2; exit 2 ;;
esac
if [ "$(id -u)" -eq 0 ]; then
    echo "Run as the ordinary Steam Frame user without sudo." >&2
    exit 2
fi
if [ ! -f /opt/steamvr/bin/linuxarm64/vrpathreg ]; then
    echo "SteamVR runtime not found at /opt/steamvr/bin/linuxarm64/vrpathreg." >&2
    exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "Python 3.11+ is required." >&2
    exit 2
fi

umask 077
workdir=$(mktemp -d "${TMPDIR:-/tmp}/frame-standalone-install.XXXXXXXX")
trap 'rm -rf -- "$workdir"' EXIT
trap 'exit 1' HUP INT TERM

archive="$workdir/FrameFingerTuning-ARM64.tar.gz"
if [ -n "$bundle_url" ]; then
    if ! command -v curl >/dev/null 2>&1; then
        echo "curl is required for --url downloads." >&2
        exit 2
    fi
    echo "Downloading FrameFingerTuning-ARM64.tar.gz..." >&2
    curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' \
        --connect-timeout 10 --max-time 180 --max-filesize 67108864 \
        -o "$archive" -- "$bundle_url"
else
    if [ ! -f "$bundle_path" ] || [ -L "$bundle_path" ]; then
        echo "Local bundle must be a regular file (not a symlink): $bundle_path" >&2
        exit 2
    fi
    cp -- "$bundle_path" "$archive"
fi

# Safely inspect the archive (hash + size/path/symlink bounds) and extract only
# manager/frame-task-runner when bootstrapping a fresh headset.
runner_out="$workdir/frame-task-runner"
python3 - "$archive" "$expected_sha" "$runner_out" <<'PY'
import hashlib
import os
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath

archive_path = Path(sys.argv[1])
expected_sha = sys.argv[2].lower()
runner_out = Path(sys.argv[3])

MAX_ARCHIVE_BYTES = 64 << 20
MAX_TOTAL_BYTES = 128 << 20
MAX_FILE_BYTES = 48 << 20
MAX_ENTRIES = 256

size = archive_path.stat().st_size
if size <= 0 or size > MAX_ARCHIVE_BYTES:
    sys.exit("Archive size out of allowed bounds.")

with archive_path.open("rb") as f:
    actual_sha = hashlib.file_digest(f, "sha256").hexdigest()
if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
    sys.exit("Invalid --sha256 format (expected 64 hex chars).")
if actual_sha != expected_sha:
    sys.exit(f"SHA-256 mismatch: expected {expected_sha}, got {actual_sha}")

seen = set()
total_size = 0
has_manifest = False
has_sig = False
runner_bytes = None

with tarfile.open(archive_path, "r:gz") as tar:
    for member in tar:
        raw_name = member.name
        if "\\" in raw_name or "\x00" in raw_name or ":" in raw_name:
            sys.exit(f"Unsafe archive entry path: {raw_name}")
        path = PurePosixPath(raw_name)
        if (
            not path.parts
            or path.is_absolute()
            or ".." in path.parts
            or any(part in ("", ".") for part in path.parts)
            or member.issparse()
            or not (member.isfile() or member.isdir())
        ):
            sys.exit(f"Unsafe archive member: {raw_name}")
        norm = path.as_posix()
        if norm in seen:
            sys.exit(f"Duplicate archive member: {norm}")
        seen.add(norm)
        if len(seen) > MAX_ENTRIES:
            sys.exit("Archive exceeds maximum entry count.")
        if member.isfile():
            if member.size > MAX_FILE_BYTES:
                sys.exit(f"Archive entry exceeds size limit: {norm}")
            total_size += member.size
            if total_size > MAX_TOTAL_BYTES:
                sys.exit("Archive exceeds maximum extracted size.")
            if norm == "bundle-manifest.json":
                has_manifest = True
            elif norm == "bundle-manifest.json.sig":
                if member.size != 64:
                    sys.exit("Invalid signature file length (expected 64 bytes).")
                has_sig = True
            elif norm == "manager/frame-task-runner":
                stream = tar.extractfile(member)
                if stream is None:
                    sys.exit("Unable to read manager/frame-task-runner.")
                runner_bytes = stream.read()
                if runner_bytes[:6] != b"\x7fELF\x02\x01" or runner_bytes[18:20] != b"\xb7\x00":
                    sys.exit("manager/frame-task-runner is not a Linux ARM64 ELF binary.")

if not (has_manifest and has_sig):
    sys.exit("Archive is missing bundle-manifest.json or bundle-manifest.json.sig.")
if runner_bytes is None:
    sys.exit("Archive is missing manager/frame-task-runner.")

runner_out.write_bytes(runner_bytes)
os.chmod(runner_out, 0o700)
print(f"Verified archive transport SHA-256: {actual_sha}", file=sys.stderr)
PY

# Prefer the already-installed trusted runner when present; otherwise bootstrap
# with the extracted runner (which still enforces Ed25519 signature verification).
installed_runner="$HOME/.local/share/frame-finger-release/manager/current/frame-task-runner"
if [ -f "$installed_runner" ] && [ ! -L "$installed_runner" ] && [ -x "$installed_runner" ]; then
    runner="$installed_runner"
else
    runner="$runner_out"
fi

set -- install --bundle "$archive"
if [ "$allow_stream" -eq 1 ]; then
    set -- "$@" --allow-stream-interrupt
fi
if [ "$no_restart" -eq 1 ]; then
    set -- "$@" --no-restart
fi

"$runner" "$@"
