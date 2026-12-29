#!/usr/bin/env python3
"""Root-only retry of an exact planned-capacity refusal before any v1.4 staging."""
import argparse
import os
from pathlib import Path
import sys
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts import migrate_iot_v14 as host
from scripts import bootstrap_pilot as h,bootstrap_control as b
from scripts.upgrade_control_router import exact_file,operation_lock,sha,BROKER
from infra_deploy.engine import Docker,atomic_write
from infra_deploy.protocol import decode
from control_v2 import model

EXPECTED_FAILURE={"version":1,"phase":"planned","category":"Refused"}

def preview(d):
    """No writes, no image pull, no service mutation. Verify full old stack."""
    old_raw=exact_file(host.STATE,0o600)
    fail_raw=exact_file(host.FAILURE,0o600,4096)
    old=decode(old_raw)
    h.need(old_raw==model.data(old) and old.get("phase")=="rolled_back" and old.get("env_sha") is None,
           "Not an unstaged rolled-back v14 attempt")
    h.need(fail_raw==model.data(EXPECTED_FAILURE),"Failure was not exact planned refusal")
    h.need(not any(host.exists(p) for p in (host.ENV,host.PRIVATE,host.PUBLIC,host.CONF)),
           "Existing v14 artifacts; admin review required")
    h.need(exact_file(BROKER,0o644)==host.m.broker_bytes(True),"Legacy broker guard not restored")
    ops=host.Ops(d,reuse_images=True)
    ops.validate(old)
    new=host.baseline(d)
    h.need(old=={**new,"phase":"rolled_back"},"Restored legacy baseline differs from failed attempt")
    # Baseline also refuses existing DynSec state and any unexpected service.
    ids=ops.verify_staged_images()
    h.need(exact_file(host.STATE,0o600)==old_raw and exact_file(host.FAILURE,0o600,4096)==fail_raw,
           "Retry journal changed")
    return old_raw,fail_raw,new,ids,ops

def archive(old_raw,fail_raw):
    # Never overwrite or delete an earlier journal, even on interruption.
    base=host.ROOT/("v14-retry-archive-"+sha(old_raw+fail_raw))
    dest=base
    for attempt in range(1,100):
        if not host.exists(dest):break
        h.need(dest.is_dir() and not dest.is_symlink() and
               exact_file(dest/host.STATE.name,0o600)==old_raw and
               exact_file(dest/host.FAILURE.name,0o600)==fail_raw,
               "Prior retry archive incomplete or changed; inspect interrupted attempt")
        dest=base.with_name(base.name+f"-{attempt:02d}")
    h.need(not host.exists(dest),"Too many retry archives")
    dest.mkdir(mode=0o700)
    atomic_write(dest/host.STATE.name,old_raw)
    atomic_write(dest/host.FAILURE.name,fail_raw)
    h.need(exact_file(dest/host.STATE.name,0o600)==old_raw and exact_file(dest/host.FAILURE.name,0o600)==fail_raw,"Retry archive differs")
    fd=os.open(host.ROOT,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    return dest

def apply(d):
    old_raw,fail_raw,new,ids,ops=preview(d)
    dest=archive(old_raw,fail_raw)
    # Hold the global operation lock across preview/archive/start. Require
    # candidate artifacts and image IDs still unchanged immediately before
    # rearming. No network pull occurs on retry.
    h.need(not any(host.exists(p) for p in (host.ENV,host.PRIVATE,host.PUBLIC,host.CONF)),"Unexpected staged artifacts")
    h.need(exact_file(host.STATE,0o600)==old_raw and exact_file(host.FAILURE,0o600,4096)==fail_raw,"Retry journal drift")
    h.need(ops.verify_staged_images()==ids,"Local image IDs changed")
    host.save(new)
    return host.converge(new,ops,host.save)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply",action="store_true")
    args=parser.parse_args()
    try:
        h.need(os.geteuid()==0 and (b.STATE/"lock").is_file(),"Root host required")
        os.umask(0o077)
        with operation_lock(False):
            d=Docker(config_dir=str(b.ROOT/"registry"))
            if args.apply:
                apply(d);print("IOT V14 RETRY PASS")
            else:
                preview(d);print("RETRY DRY RUN PASS: exact planned refusal, healthy v1.3, pinned cached images; full v1.4 reserve checked after stop")
    except BaseException as exc:
        category=type(exc).__name__
        if category not in host.CATEGORIES:category="Other"
        try:
            s=decode(exact_file(host.STATE,0o600));phase=s.get("phase")
            if phase not in host.PHASES:phase="unverified"
        except BaseException:phase="unverified"
        print(f"RETRY REFUSED OR FAILED: phase={phase}; category={category}",flush=True)
        parser.exit(1,"No static rollback after public commit; inspect local journal.\n")

if __name__=="__main__":main()
