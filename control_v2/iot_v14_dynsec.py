#!/usr/bin/env python3
"""One-time offline conversion of legacy Mosquitto credentials to DynSec 2.1.

Never logs or returns plaintext credentials. The legacy files remain untouched.
Call the pure builder in CI and call the root-only installer ONLY from the
verified, locked, stopped-broker migration transaction; never expose as HTTP/SSH.
"""
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile

MANAGER = "iot-provisioner"
BACKEND = "backend"
ROLE_MANAGER = "iot-provisioner"
ROLE_BACKEND = "iot-backend"
ROLE_DEVICE = "iot-device"
CONTROL = "$CONTROL/dynamic-security/v1"
RESPONSE = CONTROL + "/response"
FILENAME = "dynamic-security.json"
UID = GID = 1883
DEVICE = re.compile(r"[a-z0-9][a-z0-9-]{1,30}[a-z0-9]", re.ASCII)
HASH = re.compile(rb"\$7\$([1-9][0-9]{0,6})\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)")
ITERATIONS = 100_000
# Mosquitto v2.1.4 libcommon/password_common.c: pw__create_sha512_pbkdf2
# generates HASH_LEN (64) bytes, and pw__decode_sha512_pbkdf2 accepts
# historical 12-byte salts as well as 64-byte salts. Both use 64-byte hashes.
LEGACY_SALT_LENGTHS = (12, 64)
NEW_SALT_LENGTH = 64
MAX_DEVICES = 16
# 2.1 may create default admin + democlient if config is absent. The fixed
# Compose entrypoint must refuse missing, symlink or empty JSON before exec.
BROKER_ENTRYPOINT = ["/bin/sh", "-ec",
    'umask 077; test -f /mosquitto/data/dynamic-security.json && '
    'test ! -L /mosquitto/data/dynamic-security.json && '
    'test -s /mosquitto/data/dynamic-security.json && '
    'test "$(stat -c %u:%g:%a:%h /mosquitto/data/dynamic-security.json)" = 1883:1883:600:1 && '
    'exec /usr/sbin/mosquitto -c /mosquitto/config/mosquitto-dynsec.conf']

class MigrationError(ValueError):
    """Fixed, non-secret validation error."""

def require(ok, message):
    if not ok:
        raise MigrationError(message)

def decode_b64(raw):
    try:
        value = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        raise MigrationError("Malformed legacy hash encoding") from None
    require(base64.b64encode(value) == raw, "Noncanonical legacy hash encoding")
    return value

def password_records(raw):
    """Return bounded, validated encoded hashes. No rehashing old credentials."""
    require(type(raw) is bytes and 0 < len(raw) <= 16384 and raw.endswith(b"\n"),
            "Invalid legacy password file")
    out = {}
    for line in raw[:-1].split(b"\n"):
        require(len(line) <= 512 and line.count(b":") == 1, "Malformed legacy record")
        name, encoded = line.split(b":")
        try:
            username = name.decode("ascii")
        except UnicodeError:
            raise MigrationError("Malformed legacy account") from None
        require(DEVICE.fullmatch(username) and username not in out
                and username != MANAGER, "Invalid, duplicate or reserved legacy account")
        match = HASH.fullmatch(encoded)
        require(match is not None, "Unsupported legacy password hash")
        iterations, salt, digest = match.groups()
        require(1 <= int(iterations) <= 1_000_000, "Unsupported legacy hash cost")
        require(len(decode_b64(salt)) in LEGACY_SALT_LENGTHS and len(decode_b64(digest)) == 64,
                "Unsupported legacy hash dimensions")
        out[username] = encoded.decode("ascii")
    require(BACKEND in out and len(out) <= MAX_DEVICES + 1, "Unexpected legacy account count")
    return out

def manager_hash(password, *, salt=None):
    require(type(password) is str and re.fullmatch("[a-f0-9]{64}", password),
            "Invalid independent provisioning secret")
    salt = secrets.token_bytes(NEW_SALT_LENGTH) if salt is None else salt
    require(type(salt) is bytes and len(salt) == NEW_SALT_LENGTH, "Invalid hash salt")
    digest = hashlib.pbkdf2_hmac("sha512", password.encode("ascii"), salt, ITERATIONS, 64)
    return "$7$%d$%s$%s" % (ITERATIONS, base64.b64encode(salt).decode("ascii"),
                              base64.b64encode(digest).decode("ascii"))

def rule(kind, topic):
    return {"acltype": kind, "topic": topic, "allow": True, "priority": 0}

def read_rules(topic, *, pattern=False):
    return [rule("subscribePattern" if pattern else "subscribeLiteral", topic),
            rule("publishClientReceive", topic)]

def roles():
    backend = [rule("publishClientSend", "iot/+/cmd")]
    for topic in ("iot/+/telemetry", "iot/+/status", "iot/+/ack", "$SYS/broker/uptime"):
        backend.extend(read_rules(topic))
    device = [rule("publishClientSend", "iot/%u/" + name) for name in ("telemetry", "status", "ack")]
    device.extend(read_rules("iot/%u/cmd", pattern=True))
    manager = [rule("publishClientSend", CONTROL), *read_rules(RESPONSE)]
    return [{"rolename": name, "acls": rules} for name, rules in (
        (ROLE_BACKEND, backend), (ROLE_DEVICE, device), (ROLE_MANAGER, manager))]

def client(username, encoded, role):
    return {"username": username, "encoded_password": encoded,
            "roles": [{"rolename": role, "priority": 0}]}

def build_config(password_file_bytes, manager_password, *, salt=None):
    records = password_records(password_file_bytes)
    entries = [client(name, records[name], ROLE_BACKEND if name == BACKEND else ROLE_DEVICE)
               for name in sorted(records)]
    entries.append(client(MANAGER, manager_hash(manager_password, salt=salt), ROLE_MANAGER))
    return {"defaultACLAccess": {"publishClientSend": False, "publishClientReceive": False,
                                 "subscribe": False, "unsubscribe": True},
            "clients": entries, "groups": [], "roles": roles()}

def config_bytes(password_file_bytes, manager_password, *, salt=None):
    return (json.dumps(build_config(password_file_bytes, manager_password, salt=salt),
                       sort_keys=True, indent=2) + "\n").encode("ascii")

def safe_dir(path, owners):
    require(path.is_absolute(), "Absolute trusted path required")
    for parent in reversed((path, *path.parents)):
        st = parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid in (owners if parent == path else (0,))
                and not stat.S_IMODE(st.st_mode) & 0o022, "Unsafe migration directory")

def read_legacy(path):
    safe_dir(path.parent, (0,))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and (st.st_uid, st.st_gid) == (UID, GID)
                and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1
                and 0 < st.st_size <= 16384, "Unsafe legacy password file")
        raw = stream.read(16385)
    password_records(raw)
    return raw

def install_initial_config(legacy_passwd: Path, data_dir: Path, manager_password: str):
    """Root-only no-overwrite installation into a verified stopped broker volume.

    Caller must hold host-wide migration lock, verify broker stopped and the
    exact data volume identity, and preserve prior Compose; this module never
    starts/stops containers or accesses runtime Docker. Existing DynSec JSON
    must NEVER be replaced (could resurrect revoked credentials). Old static
    files remain unchanged and available to the pre-public rollback only.
    """
    require(os.geteuid() == 0, "Root administrator required")
    safe_dir(data_dir, (UID,))
    raw = config_bytes(read_legacy(legacy_passwd), manager_password)
    path = data_dir / FILENAME
    # Refuse even a dangling symlink or an existing state file. Atomic
    # no-clobber link ensures an unexpected file cannot be replaced.
    require(not path.exists() and not path.is_symlink(), "Existing DynSec state; no overwrite")
    fd, temp = tempfile.mkstemp(prefix=".dynsec-initial-", dir=data_dir)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), UID, GID)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temp, path, follow_symlinks=False)
        os.unlink(temp)
        directory = os.open(data_dir, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return len(json.loads(raw)["clients"]) - 2
