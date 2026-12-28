#!/usr/bin/env python3
"""Root-admin enrollment for the independent one-attempt IoT v1.4 release gate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import sys
import tempfile

sys.dont_write_bytecode = True
SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC))
from scripts import bootstrap_pilot as h

USER = "infra-ci-iot-v14"
HOME = Path("/var/lib") / USER
STATE = Path("/var/lib/infra-iot-v14-release")
MARK = STATE / "installation.json"
LIB = Path("/usr/local/lib/infra-iot-v14-release")
SBIN = Path("/usr/local/sbin")
SUDO = Path("/etc/sudoers.d") / USER
OLD_USER = "infra-ci-control"
OLD_HOME = Path("/var/lib") / OLD_USER
OLD_MARK = Path("/etc/infra-control-v2/installation.json")
OLD_PREFIX = b'restrict,command="/usr/local/sbin/infra-control-key" '
OLD_SUFFIX = b' infra-ci-control\n'
HOST = str(SBIN / "infra-iot-v14-host")
KEY = str(SBIN / "infra-iot-v14-key")
RELEASE = "9a9f308a353a87def127580390fe0f0bb2e66462"
from control_v2.iot_v14_candidate import RELEASE as APPROVED_RELEASE
DIGEST = APPROVED_RELEASE["images"]["app"].split("@",1)[1]
SIDECAR = APPROVED_RELEASE["images"]["provisioner"].split("@",1)[1]
WRAPPERS = ("bin/infra-iot-v14-host", "bin/infra-iot-v14-key")
# Exact shared dependency allowlist; no checkout globbing/import discovery.
BUNDLE = (
    "bin/infra-control-host",
    "bin/infra-control-key",
    "bin/infra-deploy-host",
    "bin/infra-deploy-key",
    "scripts/iot_v14_remote_release.py",
    "scripts/migrate_iot_v14.py",
    "control_v2/iot_v14_candidate.py",
    "control_v2/iot_v14_transaction.py",
    "control_v2/iot_v14_guard.py",
    "control_v2/iot_v14_dynsec.py",
    "control_v2/iot-v14-mosquitto.conf",
    "scripts/bootstrap_pilot.py",
    "scripts/bootstrap_control.py",
    "scripts/migrate_iot_real.py",
    "scripts/prepare_iot_real.py",
    "scripts/iot_reserved_broker.py",
    "scripts/iot_retry_resources.py",
    "scripts/preflight_control_iot_real.py",
    "scripts/provision_real_iot.py",
    "scripts/upgrade_iot_dns_candidate.py",
    "scripts/upgrade_control_router.py",
    "scripts/upgrade_control_iot.py",
    "control_v2/__init__.py",
    "control_v2/broker.py",
    "control_v2/iot_cutover_transaction.py",
    "control_v2/iot_phase_capacity.py",
    "control_v2/iot_real_candidate.py",
    "control_v2/iot_real_release.py",
    "control_v2/model.py",
    "control_v2/serve.py",
    "infra_deploy/__init__.py",
    "infra_deploy/engine.py",
    "infra_deploy/host.py",
    "infra_deploy/protocol.py",
)
MANIFEST = "scripts/iot_v14_remote_manifest.json"
PRIOR_MANIFEST_SHA = "d3e3ed08efef493125454fc0990736f22ed32a41582b4a7deb827971e181d949"
PRIOR_RELEASE = "6f661733c1d45c3854e77773d57a218db707989c"


def present(path):
    return path.exists() or path.is_symlink()


def private_file(path, mode, limit):
    h.check_parents(path)
    info = path.lstat()
    h.need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
           and stat.S_IMODE(info.st_mode) == mode and info.st_size <= limit,
           "Unsafe enrollment file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(limit + 1)
    h.need(len(raw) <= limit, "Enrollment file too large")
    return raw


def read_control_public_key():
    # No private key or existing SSH configuration is read or mutated.
    keyline = private_file(OLD_HOME / ".ssh/authorized_keys", 0o644, 4096)
    h.need(keyline.startswith(OLD_PREFIX) and keyline.endswith(OLD_SUFFIX)
           and keyline.count(b"\n") == 1 and b"\r" not in keyline,
           "Existing control authorized_keys is not the exact single restricted key")
    raw = keyline[len(OLD_PREFIX):-len(OLD_SUFFIX)]
    key = h.public_key(raw)
    h.need(key.encode() == raw, "Existing public key is not canonical Ed25519")
    marker = json.loads(private_file(OLD_MARK, 0o600, 4096))
    h.need(type(marker) is dict and set(marker) == {"v", "account", "policy_sha256", "public_key_sha256"}
           and marker["v"] == 2 and marker["account"] == OLD_USER
           and marker["public_key_sha256"] == hashlib.sha256(raw).hexdigest(),
           "Existing control enrollment marker does not authenticate its public key")
    return key


def verify_consumed_grant(key):
    """Do not overwrite, reuse or rearm the prior v1 grant."""
    prior_user="infra-ci-iot"
    prior_home=Path("/var/lib")/prior_user
    h.need(account_exists(prior_user,prior_home),"Previous release account missing")
    expected=(f'restrict,command="/usr/local/sbin/infra-iot-release-key" {key} {prior_user}\n').encode()
    h.need(private_file(prior_home/".ssh/authorized_keys",0o644,4096)==expected,"Prior restricted key differs")
    marker=json.loads(private_file(Path("/var/lib/infra-iot-release-v1/installation.json"),0o600,4096))
    h.need(marker=={"version":1,"account":prior_user,"key_sha256":hashlib.sha256(key.encode()).hexdigest(),
                     "bundle_sha256":PRIOR_MANIFEST_SHA},"Prior enrollment marker differs")
    for name,digest in (("infra-iot-release-host","33de6b54c2e37fce4c11381c2eb0ec5679589bf4ffba1d8bcfe538c3cf9898d8"),
                        ("infra-iot-release-key","18e275c8025ecb8148381b95fbcd76a4c63997513b09caa824f89332c6ba2fd2")):
        h.need(hashlib.sha256(private_file(SBIN/name,0o755,4096)).hexdigest()==digest,"Prior wrapper differs")
    want=(f"{prior_user} ALL=(root) NOPASSWD: {SBIN}/infra-iot-release-host status, {SBIN}/infra-iot-release-host deploy\n").encode()
    h.need(private_file(Path("/etc/sudoers.d")/prior_user,0o440,4096)==want,"Prior sudo grant differs")
    attempt=json.loads(private_file(Path("/etc/infra-control-v2/iot-real/remote-release-attempt.json"),0o600,4096))
    h.need(type(attempt)is dict and set(attempt)=={"version","release","step","outcome"} and attempt["version"]==1
           and attempt["release"]==PRIOR_RELEASE and attempt["step"] in ("upgrade_preview","upgrade_apply","migrate_preview","migrate_apply","verify")
           and attempt["outcome"] in ("completed","failed") and (attempt["outcome"]!="completed" or attempt["step"]=="verify"),
           "Prior one-shot grant not consumed and terminal")


def account_exists(user=USER, home=HOME):
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        return False
    h.need(0 < entry.pw_uid < 1000 and entry.pw_dir == str(home) and entry.pw_shell == "/bin/sh",
           "Account is not the expected locked system user")
    h.need(h.run(["/usr/bin/id", "-Gn", user]).split() == [user],
           "Unexpected account groups; refusing broader access")
    state = h.run(["/usr/bin/passwd", "-S", user]).split()
    h.need(len(state) > 1 and state[1] in ("L", "LK"), "Account password is not locked")
    return True


def sudoers_bytes():
    return (f"{USER} ALL=(root) NOPASSWD: {HOST} status, {HOST} deploy\n").encode()


def key_bytes(key):
    return (f'restrict,command="{KEY}" {key} {USER}\n').encode()


def sole_sudo_rules(output):
    actual = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line.startswith("("):
            continue
        if not line.startswith("(root) NOPASSWD:"):
            return False
        actual.extend(x.strip() for x in line[len("(root) NOPASSWD:"):].split(","))
    return sorted(actual) == sorted([HOST + " status", HOST + " deploy"])


def source_payloads():
    raw = (SRC / MANIFEST).read_bytes()
    h.need(len(raw) <= 16384, "Bundle manifest too large")
    manifest = json.loads(raw)
    expected = set(BUNDLE + WRAPPERS)
    h.need(type(manifest) is dict and set(manifest) == expected, "Bundle manifest allowlist mismatch")
    payloads = {}
    for rel in sorted(expected):
        path = SRC / rel
        info = path.lstat()
        h.need(stat.S_ISREG(info.st_mode) and info.st_size <= 1024 * 1024,
               "Unsafe or oversized bundle source")
        # Source checkout is reviewed/pinned by the administrator. Read each
        # artifact once, verify digest, and install the exact in-memory bytes.
        payload = path.read_bytes()
        h.need(type(manifest[rel]) is str and hashlib.sha256(payload).hexdigest() == manifest[rel],
               "Bundle source hash mismatch")
        payloads[rel] = payload
    return payloads, raw


def atomic_once(path, content, mode):
    if present(path):
        h.need(private_file(path, mode, len(content)) == content, "Existing enrollment file differs")
        return
    h.check_parents(path)
    fd, temp = tempfile.mkstemp(prefix=".iot-enroll-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temp, path)  # no replacement, even after a failed/concurrent enrollment
    finally:
        os.unlink(temp)


def expected_lib(payloads, manifest):
    files = {rel: payloads[rel] for rel in BUNDLE}
    files["manifest.json"] = manifest
    return files


def verify_lib(files):
    h.need(h.check_dir(LIB, private=True), "Bundle directory missing")
    expected_dirs = {str(p) for name in files for p in Path(name).parents if str(p) != "."}
    actual_files = set()
    actual_dirs = set()
    for entry in LIB.rglob("*"):
        rel = str(entry.relative_to(LIB))
        st = entry.lstat()
        if stat.S_ISDIR(st.st_mode):
            h.need(st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o700,
                   "Unsafe installed bundle directory")
            actual_dirs.add(rel)
        else:
            h.need(rel in files and private_file(entry, 0o644, len(files[rel])) == files[rel],
                   "Unknown or changed installed bundle file")
            actual_files.add(rel)
    h.need(actual_files == set(files) and actual_dirs == expected_dirs,
           "Installed bundle differs from exact allowlist")


def install_lib(files):
    if present(LIB):
        verify_lib(files)
        return
    h.check_parents(LIB)
    # All files are staged in a root-private sibling, then the complete bundle
    # becomes visible by one directory rename. No arbitrary files are copied.
    with tempfile.TemporaryDirectory(prefix=".infra-iot-release-", dir=LIB.parent) as tmp:
        stage = Path(tmp) / "bundle"
        stage.mkdir(mode=0o700)
        for rel, content in files.items():
            path = stage / rel
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            atomic_once(path, content, 0o644)
        h.need(not present(LIB), "Bundle appeared during enrollment")
        os.rename(stage, LIB)
    verify_lib(files)


def ssh_check():
    output = h.run(["/usr/sbin/sshd", "-T", "-C",
                    f"user={USER},host={socket.gethostname()},addr=127.0.0.1"])
    h.check_ssh(output)
    h.need("forcecommand none" in output.splitlines(), "Existing SSH ForceCommand needs manual review")


def enroll(apply, approved=False):
    h.need(not apply or approved, "Explicit pinned real-release approval required")
    h.need(os.geteuid() == 0, "Run only a reviewed pinned checkout as the host administrator")
    os.umask(0o077)
    key = read_control_public_key()
    h.need(account_exists(OLD_USER, OLD_HOME), "Existing restricted control account is missing")
    verify_consumed_grant(key)
    h.need(APPROVED_RELEASE["release"]==RELEASE and set(APPROVED_RELEASE["images"])=={"app","provisioner"}
           and DIGEST!=SIDECAR and all(re.fullmatch(r"ghcr.io/peppa2k3/iot-platform@sha256:[a-f0-9]{64}",x)
                                       for x in APPROVED_RELEASE["images"].values()),
           "Review/pinning mismatch")
    payloads, manifest = source_payloads()
    files = expected_lib(payloads, manifest)
    marker = (json.dumps({"version": 1, "account": USER,
               "key_sha256": hashlib.sha256(key.encode()).hexdigest(),
               "bundle_sha256": hashlib.sha256(manifest).hexdigest()}, sort_keys=True) + "\n").encode()
    registered = present(MARK)
    if registered:
        h.need(private_file(MARK, 0o600, 4096) == marker, "Existing enrollment marker differs")
    for path, private in ((STATE, True), (LIB, True), (HOME, False), (HOME / ".ssh", False)):
        h.check_parents(path)
        h.check_dir(path, private=private)
    exists = account_exists()
    paths = {SUDO: (sudoers_bytes(), 0o440),
             HOME / ".ssh/authorized_keys": (key_bytes(key), 0o644),
             SBIN / "infra-iot-v14-host": (payloads[WRAPPERS[0]], 0o755),
             SBIN / "infra-iot-v14-key": (payloads[WRAPPERS[1]], 0o755)}
    if not registered:
        h.need(not exists and not present(LIB) and not present(HOME)
               and not any(present(path) for path in paths)
               and (not present(STATE) or not any(STATE.iterdir())),
               "Unknown existing IoT release account/files; refusing takeover")
    else:
        if present(LIB):
            verify_lib(files)
        for path, (content, mode) in paths.items():
            if present(path):
                h.need(private_file(path, mode, len(content)) == content, "Existing IoT enrollment file differs")
    ssh_check()
    h.run(["/usr/sbin/visudo", "-c"])
    with tempfile.NamedTemporaryFile(prefix="infra-iot-sudo-", mode="wb") as f:
        f.write(sudoers_bytes())
        f.flush()
        os.fchmod(f.fileno(), 0o440)
        h.run(["/usr/sbin/visudo", "-cf", f.name])
    print("PLAN: isolated locked infra-ci-iot-v14; exact status/deploy commands only; copy verified public key.")
    print(f"Authorization: one remote attempt for reviewed owner-enrollment IoT v1.4 release {RELEASE}, app {DIGEST}, provisioner {SIDECAR}; IoT-only maintenance and unchanged fixed TLS 8883 ingress. Profile and unrelated workloads remain outside scope. Enrollment itself deploys nothing.")
    if not apply:
        print("DRY RUN PASS; rerun with --apply --approve-pinned-iot-v14 to install the new enrollment.")
        return
    h.ensure_dir(STATE, 0o700)
    atomic_once(MARK, marker, 0o600)
    install_lib(files)
    if not exists:
        h.run(["/usr/sbin/useradd", "--system", "--user-group", "--no-create-home",
               "--home-dir", str(HOME), "--shell", "/bin/sh", USER])
        h.need(account_exists(), "New IoT account verification failed")
    h.ensure_dir(HOME, 0o755)
    h.ensure_dir(HOME / ".ssh", 0o755)
    for path, (content, mode) in paths.items():
        if path != HOME / ".ssh/authorized_keys":
            atomic_once(path, content, mode)
    h.run(["/usr/sbin/visudo", "-c"])
    ssh_check()
    h.need(sole_sudo_rules(h.run(["/usr/bin/sudo", "-l", "-U", USER])),
           "Unexpected effective sudo rules; key not enrolled")
    atomic_once(HOME / ".ssh/authorized_keys", key_bytes(key), 0o644)
    print("ENROLLMENT PASS: isolated IoT key installed; no workload deployed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--approve-pinned-iot-v14", action="store_true")
    args = parser.parse_args()
    try:
        enroll(args.apply, args.approve_pinned_iot_v14)
    except (h.Refused, OSError, TypeError, ValueError, KeyError):
        # Never surface untrusted source bytes, key contents, shell output, or
        # runtime material in a public workflow log.
        parser.exit(1, "Enrollment refused; verify pinned bundle, old key/marker and host account/file preflight locally.\n")


if __name__ == "__main__":
    main()
