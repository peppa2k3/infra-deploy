#!/usr/bin/env python3
"""Admin-only, one-file route guard hotfix from the exact initial Control V2 release."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile

sys.dont_write_bytecode = True
SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC))
from scripts import bootstrap_pilot as h
from scripts import bootstrap_control as b
from control_v2.model import policy, data
from infra_deploy.protocol import decode, Rejected

FROM = "8bcb071706e1ae43aee9de941fa27c3efc3065bf"
FILES = (
    ("bin/infra-control-host", 0o755, "68fce044be307a72f68d279e280eda2dc2c965b51dfcfe99327c4c3510bfe5bf"),
    ("bin/infra-control-key", 0o755, "e7693eb5f29a95d2698c150f9e2ea4aeefc921f609d7ccd133a5a8028032e199"),
    ("control_v2/__init__.py", 0o644, "009379e843a65983e01da03b1ea8209202d2f88e889f3ffabea9ecb5198becc8"),
    ("control_v2/broker.py", 0o644, "0cedc5bed08fe63ed3f5dc252b220d0d7989e3046cf1b5f5c65d85ae27751ae3"),
    ("control_v2/model.py", 0o644, "3bb1036ab1d34d63b8902b27332bb31792782dd4eb2a3dd3c67e0ffdb8b8fcad"),
    ("control_v2/serve.py", 0o644, "c0d38bdcf1aad5a516ddd5650b0bde76b58ff0a73e6d3bc2de36bd008a6265f3"),
    ("infra_deploy/__init__.py", 0o644, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("infra_deploy/engine.py", 0o644, "84b06ad9cfec5b5002254024ce0719b32d355362ad805dc799460d0a0073c09c"),
    ("infra_deploy/protocol.py", 0o644, "e47ff3072d4b1e03412a178da8d5e3a66c2e397e57e9e6037a7dcece0b4672ba"),
)
NEW_BROKER = "e8a31af4842a6bd79afa0c6c257130f90970ae6ea76ffa451664d5317800b54c"
BROKER = b.LIB / "control_v2/broker.py"
KEY_PATH = b.HOME / ".ssh/authorized_keys"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact_file(path, mode, max_bytes=131072):
    h.check_parents(path)
    info = path.lstat()
    h.need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
           stat.S_IMODE(info.st_mode) == mode and info.st_nlink == 1 and info.st_size <= max_bytes,
           f"Unsafe or unexpected file: {path}")
    with path.open("rb") as stream:
        raw = stream.read(max_bytes + 1)
    h.need(len(raw) <= max_bytes, f"Oversized file: {path}")
    return raw


def installed_file(rel):
    if rel.startswith("bin/"):
        return Path("/usr/local/sbin") / Path(rel).name
    return b.LIB / rel


def verify_installation():
    # No adoption, unexpected application libraries, or alternate import paths.
    dirs = ((b.ROOT, True), (b.ROOT/"apps", True), (b.ROOT/"registry", True),
            (b.STATE, True), (b.STATE/"releases", True), (b.LIB, False),
            (b.LIB/"control_v2", False), (b.LIB/"infra_deploy", False),
            (b.HOME, False), (b.HOME/".ssh", False))
    for path, private in dirs:
        h.check_parents(path)
        h.need(h.check_dir(path, private=private), f"Missing control directory: {path}")
    h.need(set(x.name for x in b.LIB.iterdir()) == {"control_v2", "infra_deploy"},
           "Unexpected installed library layout")
    for module in ("control_v2", "infra_deploy"):
        expected = {Path(rel).name for rel, _, _ in FILES if rel.startswith(module + "/")}
        h.need(set(x.name for x in (b.LIB/module).iterdir()) == expected,
               f"Unexpected installed modules in {module}; review manually")
    h.need(b.check_user(), "Expected existing control account")
    p_raw = exact_file(b.ROOT/"policy.json", 0o600)
    p = policy(decode(p_raw))
    h.need(p_raw == data(p), "Installed policy differs from canonical form")
    keyline = exact_file(KEY_PATH, 0o644, 4096)
    prefix = b'restrict,command="/usr/local/sbin/infra-control-key" '
    suffix = b' infra-ci-control\n'
    h.need(keyline.startswith(prefix) and keyline.endswith(suffix), "Unexpected SSH key restriction")
    key = h.public_key(keyline[len(prefix):-len(suffix)])
    h.need(keyline == prefix + key.encode("ascii") + suffix, "Unexpected SSH key line")
    marker = data({"v": 2, "account": b.USER, "policy_sha256": sha(p_raw),
                   "public_key_sha256": sha(key.encode("ascii"))})
    h.need(exact_file(b.MARK, 0o600) == marker, "Installation marker does not match policy and key")
    h.need(exact_file(b.SUDO, 0o440) ==
           b'infra-ci-control ALL=(root) NOPASSWD: /usr/local/sbin/infra-control-host ""\n',
           "Unexpected installed sudo rule")
    h.run(["/usr/sbin/visudo", "-c"])
    h.need(b.sole_sudo_rule(h.run(["/usr/bin/sudo", "-l", "-U", b.USER])), "Unexpected effective sudo grants")

    broker_hash = None
    for rel, mode, expected_sha in FILES:
        path = installed_file(rel)
        actual_sha = sha(exact_file(path, mode))
        src_sha = sha((SRC/rel).read_bytes())
        target_sha = NEW_BROKER if path == BROKER else expected_sha
        h.need(src_sha == target_sha, f"Upgrade source differs: {rel}")
        allowed = (expected_sha, NEW_BROKER) if path == BROKER else (expected_sha,)
        h.need(actual_sha in allowed, f"Installed control file differs; no overwrite: {rel}")
        if path == BROKER:
            broker_hash = actual_sha
    return broker_hash


@contextmanager
def operation_lock(apply):
    path = b.STATE / "lock"
    if path.exists() or path.is_symlink():
        exact_file(path, 0o600, 4096)
    elif not apply:
        # Preview has no side effects. --apply repeats all checks under the lock.
        yield
        return
    flags = os.O_RDWR | os.O_NOFOLLOW
    if apply:
        flags |= os.O_CREAT
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        h.need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
               stat.S_IMODE(info.st_mode) == 0o600, "Unsafe broker lock")
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise h.Refused("Control operation in progress; retry after it completes") from exc
        yield


def atomic_broker_replace():
    raw = (SRC/"control_v2/broker.py").read_bytes()
    h.need(sha(raw) == NEW_BROKER, "Replacement broker digest changed")
    compile(raw, str(BROKER), "exec")
    fd, name = tempfile.mkstemp(prefix=".broker-update-", dir=BROKER.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
        os.replace(name, BROKER)
        directory = os.open(BROKER.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def upgrade(apply):
    h.need(os.geteuid() == 0, "Run from reviewed admin checkout with sudo")
    os.umask(0o077)
    # Prevent creating anything unless the existing exact installation is recognized.
    verify_installation()
    with operation_lock(apply):
        old = verify_installation()
        print(f"PLAN: one-file route guard hotfix from {FROM}; policy/key/sudo/state/workloads unchanged.")
        if old == NEW_BROKER:
            print("ALREADY UPDATED: installed broker matches the reviewed replacement.")
            return
        if not apply:
            print("DRY RUN PASS. Re-run with --apply to atomically update broker.py only.")
            return
        atomic_broker_replace()
        h.need(verify_installation() == NEW_BROKER, "Post-upgrade verification failed")
        print("UPGRADE PASS: installed broker.py matches pinned digest. No deployment performed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        upgrade(args.apply)
    except (h.Refused, Rejected, OSError, ValueError, TypeError, KeyError) as exc:
        parser.exit(1, "Upgrade refused: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
