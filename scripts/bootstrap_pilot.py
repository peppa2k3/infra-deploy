#!/usr/bin/env python3
"""Operator-run, opt-in bootstrap for one loopback-only pilot. Never changes sshd/Traefik."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import shutil
import stat
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
USER = "infra-ci-pilot"
APP = "pilot"
ENV = "staging"
PROJECT = "infra-pilot-staging"
HOME = Path("/var/lib/infra-ci-pilot")
CONFIG = Path("/etc/infra-deploy/apps") / APP / ENV
MARKER = Path("/var/lib/infra-deploy/pilot-bootstrap.json")
SUDOERS = Path("/etc/sudoers.d/infra-ci-pilot")


class Refused(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def public_key(data):
    """Accept exactly an OpenSSH Ed25519 public key; discard the arbitrary comment."""
    need(len(data) <= 4096, "Public key file too large")
    try:
        line = data.decode("ascii").strip()
        need("\n" not in line and "\r" not in line, "Expected one public key")
        fields = line.split()
        need(len(fields) >= 2 and fields[0] == "ssh-ed25519", "Expected ssh-ed25519 public key, not private key")
        blob = base64.b64decode(fields[1], validate=True)
        name_len = struct.unpack(">I", blob[:4])[0]
        name = blob[4:4+name_len]
        key_len = struct.unpack(">I", blob[4+name_len:8+name_len])[0]
        need(name == b"ssh-ed25519" and key_len == 32 and len(blob) == 8+name_len+key_len,
             "Malformed Ed25519 public key")
        return f"ssh-ed25519 {base64.b64encode(blob).decode('ascii')}"
    except (ValueError, UnicodeError, struct.error) as exc:
        raise Refused("Malformed Ed25519 public key") from exc


def validate_port(port):
    need(type(port) is int and 18000 <= port <= 29999, "Pilot port must be 18000-29999")
    return port


def check_engine_version(version):
    # Docker <28 can expose loopback-published ports to same-L2 neighbors.
    # Fail closed on prerelease/ambiguous versions; never upgrade a live daemon here.
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:\+[A-Za-z0-9._-]+)?", version.strip())
    need(match is not None and tuple(map(int, match.groups())) >= (28, 0, 0),
         "Pilot loopback publishing requires Docker Engine 28.0.0+; do not upgrade the live VPS for this demo")


def authorized_line(key):
    return (f'restrict,command="/usr/local/sbin/infra-deploy-key {APP} {ENV}" {key} {USER}\n').encode()


def sudoers_line():
    return f"{USER} ALL=(root) NOPASSWD: /usr/local/sbin/infra-deploy-host {APP} {ENV}\n".encode()


def run(args, *, timeout=45):
    # Only fixed commands/arguments; never a shell or user-provided private key.
    try:
        proc = subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                              text=True, env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8","HOME":"/root"})
        return proc.stdout.strip()
    except subprocess.CalledProcessError as exc:
        # These fixed system validators report only configuration diagnostics.
        # Do not emit Docker/other command output or any runtime environment.
        detail = ""
        if Path(args[0]).name in ("visudo", "sshd"):
            detail = ": " + ((exc.stderr or exc.stdout or "").strip()[:600])
        raise Refused(f"Preflight/installation command failed: {Path(args[0]).name} (exit {exc.returncode}){detail}; inspect locally") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused(f"Preflight/installation command failed: {Path(args[0]).name}; inspect locally") from exc


def check_ssh(output):
    config = {}
    for line in output.splitlines():
        key, _, value = line.partition(" ")
        config[key] = value
    need(config.get("pubkeyauthentication") == "yes", "Existing sshd does not allow public-key authentication")
    need(config.get("strictmodes") == "yes", "Existing sshd StrictModes is not enabled")
    keys = config.get("authorizedkeysfile", "").split()
    need(keys == [".ssh/authorized_keys"] or keys == [".ssh/authorized_keys", ".ssh/authorized_keys2"]
         or keys == ["%h/.ssh/authorized_keys"], "Custom AuthorizedKeysFile: review SSH configuration manually")
    need(config.get("authorizedkeyscommand", "none") == "none" and config.get("trustedusercakeys", "none") == "none",
         "Existing SSH key/CA source needs manual review")
    need(config.get("usepam") == "yes", "Locked-account public-key login requires manual review without PAM")
    need(config.get("authenticationmethods", "any") in ("any", "publickey"), "Existing authentication policy needs manual review")


def check_dir(path, private=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
         and (not private or not info.st_mode & 0o077), f"Unsafe existing directory: {path}")
    return True


def check_parents(path):
    for parent in reversed(path.parents):
        check_dir(parent)


def ensure_dir(path, mode):
    check_parents(path)
    if not check_dir(path, private=mode == 0o700):
        path.mkdir(mode=mode)
        os.chmod(path, mode)


def verify_file(path, content, mode):
    check_parents(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == mode,
         f"Unsafe existing file: {path}")
    need(path.read_bytes() == content, f"Existing file differs; refusing overwrite: {path}")
    return True


def install_file(path, content, mode):
    if verify_file(path, content, mode):
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        # Keep the incomplete file for operator inspection rather than silently overwrite.
        raise


def config_files(port):
    compose = (ROOT/"examples/pilot/compose.yml").read_bytes()
    spec = json.loads((ROOT/"examples/pilot/manifest.json").read_text())
    spec["health_url"] = f"http://127.0.0.1:{port}/"
    return {
        CONFIG/"compose.yml": (compose, 0o644),
        CONFIG/"manifest.json": ((json.dumps(spec, indent=2)+"\n").encode(), 0o644),
        CONFIG/"runtime.env": (f"PILOT_PORT={port}\n".encode(), 0o600),
    }


def controller_files():
    files = {}
    for name in ("__init__.py", "protocol.py", "engine.py", "host.py"):
        files[Path("/usr/local/lib/infra-deploy/infra_deploy")/name] = ((ROOT/"infra_deploy"/name).read_bytes(),0o644)
    for name in ("infra-deploy-host","infra-deploy-key"):
        files[Path("/usr/local/sbin")/name] = ((ROOT/"bin"/name).read_bytes(),0o755)
    return files


def account_exists():
    try:
        pw = pwd.getpwnam(USER)
    except KeyError:
        return False
    need(pw.pw_uid != 0 and pw.pw_dir == str(HOME) and pw.pw_shell == "/bin/sh",
         "Existing pilot account is not the expected isolated account")
    need(run(["/usr/bin/id","-Gn",USER]).split() == [USER], "Pilot account has unexpected supplementary groups")
    password_state = run(["/usr/bin/passwd","-S",USER]).split()
    need(len(password_state) > 1 and password_state[1] in ("L","LK"), "Pilot account password is not locked")
    return True


def preflight_port(port):
    try:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",port))
    except OSError as exc:
        raise Refused(f"Local port {port} is already in use; choose another unused pilot port") from exc


def bootstrap(key, port, apply):
    need(os.geteuid() == 0, "Run this reviewed script as root using sudo; no password is read by the script")
    port = validate_port(port)
    dirs = [
        (Path("/usr/local/lib/infra-deploy"),0o755),
        (Path("/usr/local/lib/infra-deploy/infra_deploy"),0o755),
        (Path("/etc/infra-deploy"),0o755),
        (Path("/etc/infra-deploy/apps"),0o755),
        (CONFIG.parent,0o755), (CONFIG,0o755),
        (Path("/etc/infra-deploy/docker"),0o700),
        (Path("/var/lib/infra-deploy"),0o700),
        (HOME,0o755), (HOME/".ssh",0o755),
    ]
    marker = (json.dumps({"version":1,"account":USER,"app":APP,"environment":ENV,"port":port,
                          "public_key_sha256":hashlib.sha256(key.encode()).hexdigest()},sort_keys=True)+"\n").encode()
    registered = verify_file(MARKER,marker,0o600)
    for path, mode in dirs:
        check_parents(path)
        check_dir(path,private=mode==0o700)
    exists = account_exists()
    need(not exists or registered, "Pilot account already exists without this bootstrap marker; refusing reuse")
    need(not HOME.exists() or registered, "Pilot home already exists without marker; refusing reuse")
    files = {**controller_files(),**config_files(port),HOME/".ssh/authorized_keys":(authorized_line(key),0o644),
             SUDOERS:(sudoers_line(),0o440)}
    for path,(content,mode) in files.items():
        verify_file(path,content,mode)
    if not registered:
        for command in (["ps","-aq"],["volume","ls","-q"],["network","ls","-q"]):
            need(not run(["/usr/bin/docker",*command,"--filter",f"label=com.docker.compose.project={PROJECT}"]),
                 "Existing pilot Docker resources without enrollment marker")
    check_engine_version(run(["/usr/bin/docker","version","--format","{{.Server.Version}}"]))
    preflight_port(port)
    published = run(["/usr/bin/docker","ps","--format","{{.Ports}}"])
    need(not re.search(rf":{port}->",published), "Docker already publishes the requested pilot port")
    need(shutil.disk_usage("/").free >= 3072 * 1024 * 1024, "Need at least 3 GiB free on the host")
    run(["/usr/bin/docker","compose","version"])
    run(["/usr/sbin/visudo","-c"])
    check_ssh(run(["/usr/sbin/sshd","-T","-C",f"user={USER},host={socket.gethostname()},addr=127.0.0.1"]))
    with tempfile.NamedTemporaryFile(prefix="infra-sudoers-",mode="wb") as tmp:
        tmp.write(sudoers_line()); tmp.flush()
        os.fchmod(tmp.fileno(),0o440)
        run(["/usr/sbin/visudo","-cf",tmp.name])
    print(f"PLAN: enroll {APP}/{ENV}; account {USER}; localhost:{port}; no changes to SSH daemon, firewall, Traefik, DNS or existing containers.")
    if not apply:
        print("Dry run PASS. Re-run with --apply to install the new pilot files/account.")
        return
    # Record the expected enrollment before any account creation, so identical retry is safe.
    for path, mode in dirs:
        ensure_dir(path,mode)
    install_file(MARKER,marker,0o600)
    if not exists:
        run(["/usr/sbin/useradd","--system","--user-group","--no-create-home","--home-dir",str(HOME),
             "--shell","/bin/sh",USER])
        need(account_exists(), "New pilot account verification failed")
    # The root-owned home is readable by sshd's unprivileged user (key is public).
    for path,(content,mode) in files.items():
        install_file(path,content,mode)
    run(["/usr/sbin/visudo","-c"])
    check_ssh(run(["/usr/sbin/sshd","-T","-C",f"user={USER},host={socket.gethostname()},addr=127.0.0.1"]))
    expected = f"/usr/local/sbin/infra-deploy-host {APP} {ENV}"
    need(expected in run(["/usr/bin/sudo","-l","-U",USER]), "Sudoers policy is not effective; operator review required")
    print(f"BOOTSTRAP PASS: {USER} restricted to {APP}/{ENV}; configure GitHub staging secrets and run Pilot workflow status.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-key",required=True,type=Path)
    parser.add_argument("--port",type=int,default=19081)
    parser.add_argument("--apply",action="store_true",help="Actually install reviewed pilot files and account")
    options = parser.parse_args()
    try:
        with options.public_key.open("rb") as stream:
            key = public_key(stream.read(4097))
        bootstrap(key,options.port,options.apply)
    except (Refused,OSError,ValueError) as exc:
        parser.exit(1,f"Bootstrap refused: {exc}\n")


if __name__ == "__main__":
    main()
