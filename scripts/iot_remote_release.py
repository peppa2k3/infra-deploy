#!/usr/bin/env python3
"""One-attempt, fixed-release IoT administrator delegation. No incoming payload."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC))
from scripts import migrate_iot_real as m, bootstrap_control as b, bootstrap_pilot as h
from scripts.upgrade_control_router import exact_file, operation_lock
from control_v2 import model
from control_v2.iot_real_release import LEGACY_RELEASE, APPROVED_RELEASE
from infra_deploy.engine import Docker, atomic_write
from infra_deploy.protocol import decode

ROOT = m.ROOT
ATTEMPT = ROOT / "remote-release-attempt.json"
LOCK = ROOT / "remote-release.lock"
STEPS = ("upgrade_preview", "upgrade_apply", "migrate_preview", "migrate_apply", "verify")
ALLOWED = {
    "upgrade_preview": ("upgrade_iot_dns_candidate.py",),
    "upgrade_apply": ("upgrade_iot_dns_candidate.py", "--apply"),
    "migrate_preview": ("migrate_iot_real.py", "--retry"),
    "migrate_apply": ("migrate_iot_real.py", "--retry", "--apply", "--approve-public-mqtt", "--approve-demo-downtime"),
}
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LANG": "C.UTF-8"}

def exists(path):
    return path.exists() or path.is_symlink()

def attempt():
    if not exists(ATTEMPT):
        return None
    item = decode(exact_file(ATTEMPT, 0o600, 4096))
    h.need(type(item) is dict and set(item) == {"version", "release", "step", "outcome"}
        and item["version"] == 1 and item["release"] == APPROVED_RELEASE["release"]
        and item["step"] in STEPS and item["outcome"] in ("running", "failed", "completed")
        and (item["outcome"] != "completed" or item["step"] == "verify"),
        "Unknown remote release attempt")
    return item

def last_migration_failure():
    # This may describe an earlier admin attempt; never imply that it belongs
    # to the current remote step. Only project exact enumerated values.
    try:
        path = ROOT / "last-failure.json"
        if not exists(path):
            return None
        item = decode(exact_file(path, 0o600, 4096))
        if (type(item) is dict and set(item) == {"version", "phase", "category"}
            and item["version"] == 1 and item["phase"] in m.PHASES
            and item["category"] in ("Refused", "Rejected", "OSError", "ValueError",
                "KeyError", "TypeError", "RuntimeError", "TimeoutError", "KeyboardInterrupt",
                "SSLError", "ConnectionRefusedError", "Other")):
            return {"phase": item["phase"], "category": item["category"]}
    except BaseException:
        pass
    return None

def record(step, outcome):
    item = {"version": 1, "release": APPROVED_RELEASE["release"], "step": step, "outcome": outcome}
    atomic_write(ATTEMPT, model.data(item))
    h.need(attempt() == item, "Attempt journal did not persist")

@contextmanager
def deployment_lock():
    fd = os.open(LOCK, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        info = os.fstat(fd)
        h.need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600, "Unexpected remote release lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)

def host_snapshot():
    # Existing helpers use the same broker lock, so no state is read while a
    # host migration or rollback is changing it. A status request writes nothing.
    h.need((b.STATE / "lock").is_file(), "Existing control lock required")
    with operation_lock(False):
        m.require_settled_dns_transition()
        state = m.validate_journal(decode(exact_file(m.STATE, 0o600)))
        release = state["release"]
        phase = state["phase"]
        h.need(release in (LEGACY_RELEASE, APPROVED_RELEASE), "Unexpected release")
        docker = Docker(config_dir=str(b.ROOT / "registry"))
        health = "unverified"
        if phase == "completed" and release == APPROVED_RELEASE:
            ops = m.Ops(docker)
            ops.verify_public(state)
            ops.verify_commit(state)
            health = "healthy"
        elif phase == "rolled_back":
            # Validates stopped candidate, original demo and profile route,
            # capacity and credentials, without changing any workload.
            m.retry_preview(state,docker)
            health = "demo_healthy_candidate_stopped"
        return {"release": release["release"], "phase": phase, "health": health}

def run_fixed(step):
    # Neither remote stdin nor environment nor any remote-provided path enters
    # the existing admin scripts. Their raw Docker/config output may contain
    # secrets: no subprocess streams are returned to the caller.
    name, *flags = ALLOWED[step]
    script = SRC / "scripts" / name
    exact_file(script, 0o644)
    proc = subprocess.run(["/usr/bin/python3", "-I", "-B", str(script), *flags],
        cwd="/", env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, check=False)
    h.need(proc.returncode == 0, "Fixed release step failed")

def healthy(snapshot):
    return snapshot == {"release": APPROVED_RELEASE["release"], "phase": "completed", "health": "healthy"}

def staged(snapshot):
    return snapshot["phase"] == "rolled_back" and snapshot["health"] == "demo_healthy_candidate_stopped"

def deploy():
    with deployment_lock():
        prior = attempt()
        snapshot = host_snapshot()
        # Idempotent success for a release already verified by admin or an
        # earlier attempt. Never repair a partial migration via remote input.
        if healthy(snapshot):
            return {**snapshot, "result": "already_healthy", "attempt": prior}
        h.need(prior is None, "Remote attempt exhausted; administrator review required")
        h.need(staged(snapshot), "Exact rolled-back, stopped candidate required")
        release = snapshot["release"]
        h.need(release in (LEGACY_RELEASE["release"], APPROVED_RELEASE["release"]),
            "Unknown staged release")
        steps = (("upgrade_preview", "upgrade_apply") if release == LEGACY_RELEASE["release"] else ()) + ("migrate_preview", "migrate_apply", "verify")
        step = steps[0]
        # Before any child script runs, durably consume the single attempt.
        # Crash or failed preview never results in automatic rearming.
        record(step, "running")
        try:
            for step in steps:
                record(step, "running")
                print(json.dumps({"step": step, "state": "running"}, sort_keys=True), flush=True)
                if step == "verify":
                    snapshot = host_snapshot()
                    h.need(healthy(snapshot), "Final exact release health not verified")
                else:
                    run_fixed(step)
                    if step == "upgrade_apply":
                        updated = host_snapshot()
                        h.need(updated["release"] == APPROVED_RELEASE["release"] and staged(updated),
                            "DNS transition did not settle to reviewed release")
            record("verify", "completed")
            return {**snapshot, "result": "deployed", "attempt": attempt()}
        except BaseException:
            # Attempt remains exhausted even if persistence is interrupted.
            record(step, "failed")
            raise

def main():
    if sys.argv[1:] not in (["status"], ["deploy"]) or os.geteuid() != 0:
        print('{"result":"refused"}')
        return 2
    os.umask(0o077)
    try:
        h.check_parents(ROOT)
        h.need(h.check_dir(ROOT, private=True), "Root state required")
        if sys.argv[1] == "status":
            out = {**host_snapshot(), "result": "status", "attempt": attempt(),
                   "last_migration_failure": last_migration_failure()}
        else:
            out = deploy()
        print(json.dumps(out, sort_keys=True), flush=True)
        return 0
    except BaseException:
        # No exception text (paths, configuration, secret payloads), and no
        # traceback. Only the bounded attempt step/outcome is returned.
        try:
            prior = attempt()
        except BaseException:
            prior = None
        print(json.dumps({"result": "refused_or_failed", "attempt": prior,
                          "last_migration_failure": last_migration_failure()}, sort_keys=True), flush=True)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
