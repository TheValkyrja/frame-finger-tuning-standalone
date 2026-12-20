# Static program. The public blob and unique comment arrive only on stdin.
import fcntl, json, os, stat, sys, tempfile

blob, tag = [v.encode("ascii") for v in json.load(sys.stdin)]
if not blob or not tag or not tag.startswith(b"FrameFingerTuning-"):
    sys.exit(2)
os.umask(0o077)
root = os.path.expanduser("~/.ssh")
if os.path.islink(root) or os.stat(root).st_uid != os.getuid():
    sys.exit(2)
path = os.path.join(root, "authorized_keys")
directory = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
fcntl.flock(directory, fcntl.LOCK_EX)
with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
    fcntl.flock(source, fcntl.LOCK_EX)
    before = os.fstat(source.fileno())
    if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_size > 4194304:
        sys.exit(2)
    raw = source.read(4194305)
    if len(raw) != before.st_size:
        sys.exit(2)
    lines = raw.splitlines(keepends=True)
    kept = [line for line in lines if line.split()[:3] != [b"ssh-rsa", blob, tag]]
    if len(kept) != len(lines) - 1:
        sys.exit(3)
    fd, tmp = tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(fd, 0o600)
            out.writelines(kept)
            out.flush()
            os.fsync(fd)
        current = os.stat(path, follow_symlinks=False)
        if not os.path.samestat(before, current) or current.st_mtime_ns != before.st_mtime_ns or current.st_size != before.st_size:
            sys.exit(4)
        os.replace(tmp, path)
        os.fsync(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
if any(blob in line.split() for line in kept):
    sys.exit(5)
print("removed")
