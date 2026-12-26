#!/usr/bin/env python3
"""Admin-only real IoT enrollment. Run a reviewed pinned copy, not an untrusted checkout."""
import argparse
import fcntl
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile

ROOT = Path("/etc/infra-control-v2/iot-real")
BROKER = ROOT / "mqtt"
CERTS = BROKER / "certs"
CONF = BROKER / "config"
DEVICE_ID = re.compile(r"[a-z0-9][a-z0-9-]{1,30}[a-z0-9]", re.ASCII)
CERT_FILES = ("ca.crt", "ca.key", "server.crt", "server.key")
IMAGE = "eclipse-mosquitto:2@sha256:fa12172a051310efe5bcb7a6a11b77bd5faacb82cbacd7742aa758bf024fd8e4"
DOMAIN = "iot.techreview.io.vn"
PROJECT = "infra-iot-platform-real-v1"
FIELDS = ("MONGO_PASSWORD", "MONGO_APP_PASSWORD", "MQTT_PASSWORD", "JWT_SECRET", "ADMIN_USER", "ADMIN_PASSWORD")
ACL = b'user backend\ntopic read iot/+/telemetry\ntopic read iot/+/status\ntopic read iot/+/ack\ntopic read $SYS/broker/uptime\ntopic write iot/+/cmd\n\npattern write iot/%u/telemetry\npattern write iot/%u/status\npattern write iot/%u/ack\npattern read iot/%u/cmd\n'
CONFIG = b'persistence true\npersistence_location /mosquitto/data/\nlog_dest stdout\nallow_anonymous false\npassword_file /mosquitto/config/passwd\nacl_file /mosquitto/config/acl\nmessage_size_limit 4096\nmax_packet_size 8192\nmax_queued_messages 20\nmax_queued_bytes 32768\nmax_inflight_messages 8\npersistent_client_expiration 1h\nqueue_qos0_messages false\n# Internal API and health probes only (not host-published).\nlistener 1883\nmax_connections 6\n# Authenticated TLS device fleet, one session identity per credential.\nlistener 8883\nmax_connections 24\nuse_username_as_clientid true\ncafile /mosquitto/certs/ca.crt\ncertfile /mosquitto/certs/server.crt\nkeyfile /mosquitto/certs/server.key\ntls_version tlsv1.2\n'

MONGO_INIT = b"// Executed by the official Mongo image only for a fresh data volume.\n// The root account is reserved for DB maintenance, not the API.\nconst password = process.env.MONGO_APP_PASSWORD;\nconst rootPassword = process.env.MONGO_INITDB_ROOT_PASSWORD;\nif (typeof password !== 'string' || password.length < 24 || password === rootPassword) {\n  throw new Error('Set a distinct MONGO_APP_PASSWORD of at least 24 characters');\n}\ndb.getSiblingDB('iot').createUser({\n  user: 'iot_app',\n  pwd: password,\n  roles: [{ role: 'readWrite', db: 'iot' }],\n});\n"

class ProvisionError(RuntimeError):
    pass


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # A legacy caller may accidentally supply a plaintext password as an
        # extra argument. Never echo parser input or the argument list.
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid arguments; use --help. Never pass passwords on the command line.\n")


def run(args, *, data=None, error="Command failed", **kwargs):
    try:
        return subprocess.run(
            args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=True, cwd=ROOT if ROOT.exists() else ROOT.parent, **kwargs
        ).stdout
    except (subprocess.SubprocessError, OSError):
        # Commands (including Compose errors) may contain secret values.
        raise ProvisionError(error) from None


def safe_file(path):
    if path.is_symlink() or not path.is_file():
        raise ProvisionError(f"Expected regular file: {path.relative_to(ROOT)}")


def safe_dir(path):
    if path.is_symlink() or not path.is_dir():
        raise ProvisionError(f"Expected regular directory: {path.relative_to(ROOT)}")


def mqtt_name(value):
    if not isinstance(value, str) or not value:
        raise ProvisionError("Set MQTT_HOST to the broker DNS name or IP address")
    try:
        ipaddress.ip_address(value)
        return "IP", value
    except ValueError:
        pass
    labels = value.split(".")
    if len(value) > 253 or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label, re.ASCII)
        for label in labels
    ):
        raise ProvisionError("MQTT_HOST must be a DNS name or literal IP, without URL or port")
    return "DNS", value


def check_password(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[ -~]{12,128}", value, re.ASCII):
        raise ProvisionError(f"{label} must be 12-128 printable ASCII characters")
    return value


def openssl(*args):
    return run(["openssl", *map(str, args)], error="OpenSSL TLS validation/generation failed")


def prepare_certs(host):
    """Create a whole TLS set only when absent; refuse partial sets and host mismatch."""
    kind, name = host
    if CERTS.exists() or CERTS.is_symlink():
        safe_dir(CERTS)
    else:
        CERTS.mkdir(mode=0o700)
    present = [(CERTS / name).exists() or (CERTS / name).is_symlink() for name in CERT_FILES]
    if any(present) and not all(present):
        raise ProvisionError("Partial TLS set: restore all four files from backup; no automatic overwrite")
    if not any(present):
        # All files remain private in a same-filesystem staging directory until signing succeeds.
        with tempfile.TemporaryDirectory(prefix=".tls-", dir=CERTS) as temp:
            t = Path(temp)
            openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                    "-subj", "/CN=iot-ca", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-keyout", t / "ca.key", "-out", t / "ca.crt")
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + name,
                    "-keyout", t / "server.key", "-out", t / "server.csr")
            ext = t / "extensions"
            ext.write_text(
                f"subjectAltName={kind}:{name}\n"
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n", encoding="ascii",
            )
            openssl("x509", "-req", "-in", t / "server.csr", "-CA", t / "ca.crt",
                    "-CAkey", t / "ca.key", "-CAcreateserial", "-days", "825",
                    "-extfile", ext, "-out", t / "server.crt")
            for name_ in CERT_FILES:
                p = t / name_
                p.chmod(0o600 if p.suffix == ".key" else 0o644)
                # link(2) refuses any existing destination; no accidental replacement.
                os.link(p, CERTS / name_)
    for name_ in CERT_FILES:
        safe_file(CERTS / name_)
    CERTS.chmod(0o700)
    (CERTS / "ca.key").chmod(0o600)
    (CERTS / "ca.crt").chmod(0o644)
    (CERTS / "server.crt").chmod(0o644)
    verify = "-verify_ip" if kind == "IP" else "-verify_hostname"
    openssl("verify", "-purpose", "sslserver", verify, name,
            "-CAfile", CERTS / "ca.crt", CERTS / "server.crt")
    openssl("x509", "-checkend", "604800", "-noout", "-in", CERTS / "server.crt")


# The helper gets only the config directory (no CA private key, no network),
# and passwords are supplied over stdin rather than Docker arguments/environment.
PASSWD_HELPER = r"""
set -eu
umask 077
cd /conf || exit 50
mode=$1
username=$2
if [ -L passwd ] || { [ -e passwd ] && [ ! -f passwd ]; }; then
  exit 51
fi
if [ -f passwd ]; then
  if [ "$mode" = init ]; then
    [ "$(grep -c '^backend:' passwd)" = 1 ] || exit 52
    chown 1883:1883 passwd && chmod 600 passwd || exit 53
    exit 0
  fi
  # Username is validated by the host and cannot contain regex wildcards.
  if grep -q "^$username:" passwd; then exit 3; fi
elif [ "$mode" != init ]; then
  exit 54
fi

# mosquitto_passwd's prompt mode manipulates terminal flags and may fail on a
# pipe. Its supported -U mode converts a plaintext password file into hashes.
# Use it only on a SINGLE new credential in private container tmpfs; never on
# the existing hash file. Neither password argv nor container logs are used.
scratch=$(mktemp -d /dev/shm/iot-passwd.XXXXXX) || exit 56
tmp=''
trap 'rm -rf "$scratch"; [ -z "$tmp" ] || rm -f "$tmp"' EXIT
IFS= read -r secret || exit 55
printf '%s:%s\n' "$username" "$secret" >"$scratch/new" || exit 56
mosquitto_passwd -H sha512-pbkdf2 -U "$scratch/new" >/dev/null 2>&1 || exit 57
# Some versions may fail to replace the file despite returning zero.
# Accept exactly a generated PBKDF2 hash record, never the input plaintext.
[ "$(wc -l <"$scratch/new" | tr -d '[:space:]')" = 1 ] || exit 58
IFS= read -r record <"$scratch/new" || exit 58
[ "$record" != "$username:$secret" ] || exit 58
unset secret
case "$record" in
  "$username:"'$7$'*) ;;
  *) exit 58 ;;
esac
# Passwords cannot be printed; only this verified hash is copied into config.
grep -Eq "^$username:"'\$7\$[0-9]+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$' "$scratch/new" || exit 58
tmp=$(mktemp /conf/.passwd.XXXXXX) || exit 59
if [ -f passwd ]; then
  cat passwd >"$tmp" || exit 59
  if [ -s passwd ] && [ "$(tail -c 1 passwd | od -An -tu1 | tr -d '[:space:]')" != 10 ]; then
    printf '\n' >>"$tmp" || exit 59
  fi
fi
cat "$scratch/new" >>"$tmp" || exit 59
chown 1883:1883 "$tmp" && chmod 600 "$tmp" || exit 59
# Broker watches the directory, not a single inode, so atomic replacement
# is visible on SIGHUP.
mv -f "$tmp" /conf/passwd || exit 59
tmp=''
"""


def docker_helper(image, phase, mounts, shell, *args, data=None):
    cmd = ["docker", "--host", "unix:///var/run/docker.sock", "run", "--rm", "-i", "--network", "none", "--log-driver", "none",
           "--user", "0:0", "--entrypoint", "sh"]
    for host, target in mounts:
        cmd += ["--mount", f"type=bind,source={host},target={target}"]
    try:
        p = subprocess.run(cmd + [image, "-c", shell, "provision", *args],
                           input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           cwd=ROOT)
    except OSError:
        raise ProvisionError(f"{phase}: cannot start Docker helper") from None
    if p.returncode == 3 and phase == "Password file":
        raise ProvisionError("Device already exists; no password was changed")
    diagnostics = {
        41: "cannot set broker key ownership", 42: "cannot set broker key permissions",
        50: "cannot access config directory", 51: "unsafe password file",
        52: "expected existing backend credential missing/duplicated",
        53: "cannot protect existing credential permissions", 54: "password file missing; run init first",
        55: "credential input unavailable", 56: "cannot create private tmpfs scratch file",
        57: "mosquitto_passwd failed to hash a new credential", 58: "credential hash output validation failed",
        59: "cannot stage or atomically install password file",
        126: "container helper shell not executable", 127: "container helper shell missing",
    }
    if p.returncode:
        reason = diagnostics.get(p.returncode, "container failed")
        if p.returncode == 125:
            # Classify Docker CLI errors without displaying stdout/stderr, which
            # might contain secrets with an unexpected helper/image version.
            stderr = p.stderr.lower()
            if b"toomanyrequests" in stderr or b"rate limit" in stderr:
                reason = "image registry rate limited"
            elif b"pull access denied" in stderr or b"unauthorized" in stderr:
                reason = "image pull access denied"
            elif b"mount" in stderr or b"bind source" in stderr:
                reason = "Docker bind mount failed"
            elif b"permission denied" in stderr or b"docker daemon" in stderr:
                reason = "Docker daemon unavailable or permission denied"
            else:
                reason = "Docker failed to create/run the helper"
        raise ProvisionError(f"{phase}: {reason} (exit {p.returncode})")


def install_password(image, mode, username, password):
    safe_dir(CONF)
    passwd = CONF / "passwd"
    if passwd.is_symlink():
        raise ProvisionError("Password file is a symbolic link")
    # -U uses colon-separated, trim-aware plaintext parsing; reject
    # ambiguous NEW passwords but preserve already-created credentials.
    if mode != "init" or not passwd.exists():
        if ":" in password or password != password.strip():
            raise ProvisionError("New MQTT passwords must not contain colon or surrounding spaces")
    payload = (password + "\n").encode("ascii")
    docker_helper(image, "Password file", [(CONF, "/conf")], PASSWD_HELPER,
                  mode, username, data=payload)



def password_records(raw):
    """Validate bounded broker hash records without ever displaying them."""
    if not raw or len(raw) > 16384 or not raw.endswith(b"\n"):
        raise ProvisionError("Invalid or oversized real broker password file")
    rows = {}
    for line in raw.splitlines(keepends=True):
        match = re.fullmatch(rb"([a-z0-9][a-z0-9-]{1,30}[a-z0-9]):\$7\$[0-9]+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+\n", line)
        if not match or len(line) > 512:
            raise ProvisionError("Malformed real broker password record")
        identifier = match.group(1).decode("ascii")
        if identifier in rows:
            raise ProvisionError("Duplicate real broker account")
        rows[identifier] = line
    if "backend" not in rows or len(rows) > 17:
        raise ProvisionError("Expected one backend and at most sixteen devices")
    return rows


def read_password_records():
    path = CONF / "passwd"
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 1883 or info.st_gid != 1883 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
        raise ProvisionError("Unsafe password file owner or mode")
    if info.st_size > 16384:
        raise ProvisionError("Oversized password file")
    return password_records(path.read_bytes())


def remove_device(rows, identifier):
    if identifier not in rows:
        return False
    raw = b"".join(row for key, row in rows.items() if key != identifier)
    password_records(raw)
    fd, temp = tempfile.mkstemp(prefix=".passwd.", dir=CONF)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchown(stream.fileno(), 1883, 1883)
        os.replace(temp, CONF / "passwd")
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return True


def root_dir(path, *, create=False, mode=0o700):
    """No symlinks, non-root ownership, or writable untrusted ancestors."""
    for ancestor in reversed(path.parents):
        info = ancestor.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ProvisionError("Unsafe root provisioning ancestry")
    if create and not path.exists() and not path.is_symlink():
        path.mkdir(mode=mode)
        path.chmod(mode)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != mode:
        raise ProvisionError("Unsafe provisioning directory owner or mode")


def root_file(path, mode=0o600):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != mode:
        raise ProvisionError("Unsafe provisioning file owner or mode")


def install_once(path, content, mode=0o600):
    if path.exists() or path.is_symlink():
        root_file(path, mode)
        if path.read_bytes() != content:
            raise ProvisionError("Existing provisioning file differs; manual review required")
        return
    fd, temp = tempfile.mkstemp(prefix=".stage-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temp, path)
    finally:
        os.unlink(temp)


def parse_runtime(raw):
    try:
        lines = raw.decode("ascii").splitlines()
        result = dict(line.split("=", 1) for line in lines)
    except (UnicodeError, ValueError):
        raise ProvisionError("Invalid runtime file") from None
    if len(lines) != len(FIELDS) or tuple(result) != FIELDS:
        raise ProvisionError("Unexpected runtime fields")
    if any(not re.fullmatch(r"[0-9a-f]{64}", result[name]) for name in FIELDS[:4]):
        raise ProvisionError("Invalid generated runtime secrets")
    if result["ADMIN_USER"] != "iot-admin":
        raise ProvisionError("Real administrator username must be iot-admin")
    if not re.fullmatch(r"[0-9a-f]{64}", result["ADMIN_PASSWORD"]):
        raise ProvisionError("Administrator password must be exactly 64 hex characters from a password manager")
    if len(set(result[name] for name in (*FIELDS[:4], "ADMIN_PASSWORD"))) != 5:
        raise ProvisionError("Runtime passwords must be distinct")
    return result


def runtime(*, create=False):
    path = ROOT / "runtime.env"
    digest = ROOT / "runtime.sha256"
    if path.exists() or path.is_symlink():
        root_file(path)
        raw = path.read_bytes()
        config = parse_runtime(raw)
    elif create:
        if digest.exists() or digest.is_symlink():
            raise ProvisionError("Runtime digest exists without secrets; restore securely")
        if not sys.stdin.isatty():
            raise ProvisionError("First initialization requires an interactive administrator terminal")
        username = "iot-admin"
        password = getpass.getpass("New iot-admin password (64 lowercase hex characters): ")
        if password != getpass.getpass("Confirm administrator password: "):
            raise ProvisionError("Administrator passwords differ")
        config = {name: secrets.token_hex(32) for name in FIELDS[:4]}
        config.update(ADMIN_USER=username, ADMIN_PASSWORD=password)
        raw = "".join(f"{name}={config[name]}\n" for name in FIELDS).encode("ascii")
        parse_runtime(raw)
        install_once(path, raw)
    else:
        raise ProvisionError("Runtime not initialized; run init --apply")
    expected = (hashlib.sha256(raw).hexdigest() + "\n").encode("ascii")
    if create:
        # If interrupted immediately after atomic runtime creation, the digest
        # may be safely completed from the root-owned, validated runtime.
        install_once(digest, expected)
    else:
        root_file(digest)
        if digest.read_bytes() != expected:
            raise ProvisionError("Runtime digest mismatch; manual review required")
    return config


def running_broker():
    """Identify only the exact enrolled broker, never signal other projects."""
    output = run(["docker", "--host", "unix:///var/run/docker.sock", "ps", "--filter", f"label=com.docker.compose.project={PROJECT}",
                  "--filter", "label=com.docker.compose.service=mosquitto",
                  "--format", "{{.ID}}"], error="Cannot inspect broker state").decode().splitlines()
    if not output:
        return None
    if len(output) != 1 or not re.fullmatch(r"[0-9a-f]{12,64}", output[0]):
        raise ProvisionError("Ambiguous enrolled broker")
    identifier = output[0]
    response = run(["docker", "--host", "unix:///var/run/docker.sock", "inspect", "--format", "{{json .Config.Image}} {{json .Mounts}}",
                    identifier], error="Cannot verify broker identity").decode().strip()
    try:
        image, raw = response.split(" ", 1)
        mounts = json.loads(raw)
        actual = {m["Destination"]: (m["Source"], m["RW"]) for m in mounts}
        required = {
            "/mosquitto/config": (str(CONF), False),
            "/mosquitto/certs/ca.crt": (str(CERTS / "ca.crt"), False),
            "/mosquitto/certs/server.crt": (str(CERTS / "server.crt"), False),
            "/mosquitto/certs/server.key": (str(CERTS / "server.key"), False),
        }
        if json.loads(image) != IMAGE or any(actual.get(k) != v for k, v in required.items()):
            raise ProvisionError("Running broker differs from enrolled image or mounts")
    except (ValueError, TypeError, KeyError):
        raise ProvisionError("Cannot verify broker identity") from None
    return identifier


def preflight_port():
    if running_broker():
        return
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("0.0.0.0", 8883))
    except OSError:
        raise ProvisionError("TCP 8883 already occupied; no workload changes made") from None


def read_device_password(args):
    if args.password_stdin:
        value = sys.stdin.readline(130).removesuffix("\n")
        if sys.stdin.read(1):
            raise ProvisionError("Provide exactly one password line")
    else:
        if not sys.stdin.isatty():
            raise ProvisionError("Use --password-stdin for non-interactive provisioning")
        value = getpass.getpass("Unique device password: ")
        if value != getpass.getpass("Confirm device password: "):
            raise ProvisionError("Passwords do not match")
    return check_password(value, "Device password")


def main():
    p = SafeArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="mode", required=True)
    initp = subs.add_parser("init")
    initp.add_argument("--apply", action="store_true")
    addp = subs.add_parser("add-device")
    addp.add_argument("device_id")
    addp.add_argument("--password-stdin", action="store_true")
    addp.add_argument("--apply", action="store_true")
    rev = subs.add_parser("revoke-device")
    rev.add_argument("device_id")
    rev.add_argument("--apply", action="store_true")
    rev.add_argument("--disconnect-all", action="store_true", help="explicitly restart only the verified real broker; all devices disconnect/fail OFF")
    subs.add_parser("export-ca")
    args = p.parse_args()
    try:
        if os.geteuid() != 0:
            raise ProvisionError("This utility is restricted to the host administrator")
        os.umask(0o077)
        if args.mode == "export-ca":
            root_dir(ROOT)
            root_dir(BROKER)
            root_dir(CERTS)
            root_file(CERTS / "ca.crt", 0o644)
            sys.stdout.buffer.write((CERTS / "ca.crt").read_bytes())
            return 0
        if args.mode in ("add-device", "revoke-device") and (
            not DEVICE_ID.fullmatch(args.device_id) or args.device_id == "backend"
        ):
            raise ProvisionError("Invalid or reserved device ID")
        if not args.apply:
            root_dir(ROOT.parent)
            if ROOT.exists() or ROOT.is_symlink():
                root_dir(ROOT)
            if args.mode == "init":
                preflight_port()
            else:
                runtime()
                if not running_broker():
                    raise ProvisionError("Real broker is not active; wait for verified real deployment")
                rows = read_password_records()
                if args.mode == "add-device" and (args.device_id in rows or len(rows) >= 17):
                    raise ProvisionError("Device already enrolled or fleet capacity (16) reached")
                if args.mode == "revoke-device" and args.disconnect_all:
                    print("WARNING: explicit restart will disconnect all real IoT sessions and devices should fail OFF.")
            print(f"DRY RUN PASS: {args.mode} for {DOMAIN}; no DNS, firewall, Traefik, or workload changes. Use --apply.")
            return 0
        if args.mode == "init":
            # Before ROOT exists, global Docker queries need a valid cwd.
            root_dir(ROOT.parent)
            root_dir(ROOT, create=True)
        else:
            root_dir(ROOT)
        fd = os.open(ROOT / ".provision.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        with os.fdopen(fd, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if args.mode == "init":
                preflight_port()
                root_dir(BROKER, create=True)
                root_dir(CONF, create=True, mode=0o755)
                cfg = runtime(create=True)
                install_once(ROOT / "mongo-init.js", MONGO_INIT, 0o644)
                install_once(CONF / "acl", ACL, 0o644)
                install_once(CONF / "mosquitto.conf", CONFIG, 0o644)
                root_dir(CERTS, create=True)
                prepare_certs(("DNS", DOMAIN))
                for name in ("ca.crt", "server.crt"):
                    root_file(CERTS / name, 0o644)
                root_file(CERTS / "ca.key")
                docker_helper(IMAGE, "TLS broker key", [(CERTS / "server.key", "/key")],
                              "set -eu; chown 1883:1883 /key || exit 41; chmod 600 /key || exit 42")
                if (CONF / "passwd").exists():
                    read_password_records()
                install_password(IMAGE, "init", "backend", cfg["MQTT_PASSWORD"])
                read_password_records()
                print("Real IoT provisioning PASS; existing materials preserved. No deployment performed.")
            else:
                cfg = runtime()
                root_dir(BROKER)
                root_dir(CONF, mode=0o755)
                root_dir(CERTS)
                identifier = running_broker()
                if not identifier:
                    raise ProvisionError("Real broker is not active; wait for verified real deployment")
                rows = read_password_records()
                if args.mode == "add-device":
                    if args.device_id in rows or len(rows) >= 17:
                        raise ProvisionError("Device already enrolled or fleet capacity (16) reached")
                    value = read_device_password(args)
                    if value in cfg.values():
                        raise ProvisionError("Device password must differ from service/account credentials")
                    install_password(IMAGE, "add", args.device_id, value)
                    read_password_records()
                else:
                    changed = remove_device(rows, args.device_id)
                    if not changed and not args.disconnect_all:
                        print("Device credential already absent; no change.")
                        return 0
                    if args.disconnect_all:
                        print("WARNING: restarting verified real IoT broker only; all devices disconnect/fail OFF.")
                        if running_broker() != identifier:
                            raise ProvisionError("Broker changed during operation; credential revoked, verify manually")
                        run(["docker", "--host", "unix:///var/run/docker.sock", "restart", "--time", "15", identifier],
                            error="Credential removed, but broker restart failed; disconnect/verify sessions manually")
                        print("Credential absent; real broker restart requested. Verify health before trusting sessions.")
                        return 0
                run(["docker", "--host", "unix:///var/run/docker.sock", "kill", "--signal", "SIGHUP", identifier],
                    error="Credential file updated; broker reload failed. Administrator must verify broker and reload.")
                print("Device credentials saved; broker reloaded." if args.mode == "add-device" else
                      "Credential removed and reload requested; previously authenticated sessions may remain until disconnect.")
    except (ProvisionError, OSError, UnicodeError, EOFError) as err:
        message = str(err) if isinstance(err, ProvisionError) else "Host I/O failed; check permissions and interactive terminal"
        print("Provisioning refused: " + message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
