#!/usr/bin/env python3
"""Upgrade the existing v1.4 managed IoT app+provisioner, preserving DynSec/DB."""
import argparse, json, os, re, subprocess, sys
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts import migrate_iot_v14 as h
from scripts.upgrade_control_router import exact_file,operation_lock,sha,BROKER
from infra_deploy.engine import Docker,atomic_write
from infra_deploy.protocol import decode
from control_v2 import model

BASE_RELEASE=h.v.RELEASE.copy()
ROOT=h.ROOT
ARCHIVE=ROOT/"v15-release-archive"
STAGE=ROOT/"v15-stage.json"
JOURNAL=ROOT/"v15-release-state.json"
RELEASE_FILE=Path(__file__).with_name("iot_v15_release.json")
VERSION="1.5-device-profiles"
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def read_release():
    release=json.loads(RELEASE_FILE.read_text())
    need(set(release)=={"release","images"} and re.fullmatch("[0-9a-f]{40}",release["release"]) and
         set(release["images"])=={"app","provisioner"} and len(set(release["images"].values()))==2 and
         all(re.fullmatch("ghcr.io/peppa2k3/iot-platform@sha256:[0-9a-f]{64}",x) for x in release["images"].values()),
         "Invalid exact release")
    need(release!=BASE_RELEASE,"Expected a new release")
    return release
def set_release(release):
    h.v.RELEASE=release
def broker_bytes():
    return h.guard.guarded_bytes(h.m.broker_bytes(True))
def render(policy,release,public):
    set_release(release)
    return h.v.compose_plan(policy,release,public=public)
def verify_images(d,release):
    set_release(release)
    h.prep.verify_image(d,release)
    for role,image in release["images"].items():
        info=decode(d.run(["image","inspect",image],30).encode())[0]
        cfg=info["Config"];labels=cfg.get("Labels",{})
        need(info["Os"]=="linux" and info["Architecture"]=="amd64" and
             cfg["User"]=={"app":"1000:1000","provisioner":"10001:10001"}[role] and
             labels.get("org.opencontainers.image.source")=="https://github.com/peppa2k3/iot-platform" and
             labels.get("org.opencontainers.image.revision")==release["release"] and
             labels.get("org.opencontainers.image.version")==VERSION and
             labels.get("io.github.peppa2k3.iot-platform.role")==role,"Image provenance differs")
        if role=="provisioner":
            need(cfg["Cmd"]==["python3","-I","-B","/app/service.py"],"Unexpected sidecar command")
def metadata(path,value):
    atomic_write(path,model.data(value))
def journal(release,phase,old):
    metadata(JOURNAL,dict(release=release,phase=phase,baseline_sha=sha(model.data(old))))
def check_components(d,old):
    x=h.inspect(d)
    need(set(x)=={"app","mongo","mosquitto","provisioner"},"Unexpected project resources")
    need(x["mongo"]["Id"]==old["mongo_id"] and h.mounts(x["mongo"])==old["mongo_mounts"],"Mongo identity changed")
    need(x["mosquitto"]["Id"]==exact_file(ARCHIVE/"broker-id",0o600).decode().strip(),"Broker identity changed")
    need(h.mounts(x["mosquitto"])==decode(exact_file(ARCHIVE/"broker-mounts.json",0o600)) and any(z["source"]==old["mqtt_volume"] and z["target"]=="/mosquitto/data" for z in h.mounts(x["mosquitto"])),"Broker mounts changed")
    for name in ("mongo","mosquitto"):
        need(x[name]["State"]["Running"] and x[name]["State"]["Health"]["Status"]=="healthy","Database or broker is not healthy")
    return x
def up(d,path,*services):
    d.run(h.Ops(d).cmd(path)+["up","-d","--no-deps","--no-build","--pull","never","--wait","--wait-timeout","240",*services],300)
def archive(d,old):
    need(not ARCHIVE.exists() and not ARCHIVE.is_symlink(),"Archive already exists; use explicit recovery")
    ARCHIVE.mkdir(mode=0o700)
    for path in (h.STATE,h.PRIVATE,h.PUBLIC):
        atomic_write(ARCHIVE/path.name,exact_file(path,0o600))
    atomic_write(ARCHIVE/"broker.py",exact_file(BROKER,0o644))
    x=h.inspect(d)
    atomic_write(ARCHIVE/"broker-id",(x["mosquitto"]["Id"]+"\n").encode())
    metadata(ARCHIVE/"broker-mounts.json",h.mounts(x["mosquitto"]))
    # Private local backup, never returned through SSH or logs; no root password printed.
    dyn=Path(old["mqtt_volume"])/"dynamic-security.json"
    need(dyn.is_file() and not dyn.is_symlink() and dyn.stat().st_uid==1883 and dyn.stat().st_nlink==1,"Unexpected DynSec file")
    atomic_write(ARCHIVE/"dynsec-backup.json",dyn.read_bytes())
    fd=os.open(ARCHIVE/"mongo.archive.gz",os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as out:
            proc=subprocess.run([d.executable,"exec",x["mongo"]["Id"],"sh","-ec",
                'exec mongodump --quiet --username iot --password "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --db iot --archive --gzip'],
                env=d.env,stdout=out,stderr=subprocess.DEVNULL,timeout=240)
            need(proc.returncode==0,"Mongo backup failed")
            out.flush(); os.fsync(out.fileno())
        need((ARCHIVE/"mongo.archive.gz").stat().st_size>0,"Empty backup")
    except BaseException:
        raise RuntimeError("Private backup incomplete")
def restore_before_public(d,old):
    set_release(BASE_RELEASE)
    # Old public Compose and journal are still untouched; never restore DB/DynSec.
    need(exact_file(h.STATE,0o600)==model.data(old),"Old journal changed")
    for path in (h.PRIVATE,h.PUBLIC):
        need(exact_file(path,0o600)==exact_file(ARCHIVE/path.name,0o600),"Old Compose changed")
    need(exact_file(BROKER,0o644)==exact_file(ARCHIVE/"broker.py",0o600),"Old guard changed")
    d.run(h.Ops(d).cmd(h.PUBLIC)+["stop","app"],120)
    up(d,h.PUBLIC,"provisioner")
    up(d,h.PUBLIC,"app")
    h.Ops(d).verify_public(old)
def apply(d,release):
    set_release(BASE_RELEASE)
    old=decode(exact_file(h.STATE,0o600))
    if old["release"]==release and old["phase"]=="completed":
        set_release(release);h.Ops(d).verify_public(old);print("IOT V15 ALREADY HEALTHY");return
    need(old["release"]==BASE_RELEASE and old["phase"]=="completed","Expected settled v1.4")
    h.Ops(d).verify_public(old)
    legacy,_=h.snapshot()
    policy=legacy["old_policy"]
    for img in release["images"].values():d.run(["pull",img],600)
    verify_images(d,release)
    set_release(BASE_RELEASE)
    archive(d,old)
    journal(release,"pre_public",old)
    # Keep broker exposed and unchanged. The stage uses only the app+sidecar
    # from the exact private plan; no dependency, network or volume recreation.
    stage=render(policy,release,False)
    metadata(STAGE,stage)
    try:
        d.run(h.Ops(d).cmd(h.PUBLIC)+["stop","app"],120)
        up(d,STAGE,"provisioner")
        up(d,STAGE,"app")
        d.run(h.Ops(d).cmd(STAGE)+["exec","-T","app","node","-e",h.OWNER],60)
        check_components(d,old)
    except BaseException:
        restore_before_public(d,old)
        journal(release,"rolled_back",old)
        raise RuntimeError("Private candidate failed; v1.4 restored")
    # Once public activation is attempted, never downgrade a profile-aware
    # app automatically. New owner operations may already have been accepted.
    journal(release,"public_starting",old)
    forward(d,release,old,policy)
def forward(d,release,old,policy):
    set_release(release)
    verify_images(d,release)
    check_components(d,old)
    new={**old,"release":release,"phase":"public_starting"}
    for path,public in ((h.PRIVATE,False),(h.PUBLIC,True)):
        metadata(path,render(policy,release,public))
    # Preserve v1.4 archive and change only the exact reservation digest pair.
    atomic_write(BROKER,broker_bytes());os.chmod(BROKER,0o644)
    metadata(h.STATE,new)
    up(d,h.PUBLIC,"app")
    h.Ops(d).verify_public(new)
    check_components(d,old)
    metadata(h.STATE,{**new,"phase":"completed"})
    journal(release,"completed",old)
    print("IOT V15 RELEASE PASS",flush=True)
def recover(d,release):
    old=decode(exact_file(ARCHIVE/h.STATE.name,0o600))
    j=decode(exact_file(JOURNAL,0o600))
    need(j["release"]==release and j["baseline_sha"]==sha(model.data(old)),"Recovery journal differs")
    legacy,_=h.snapshot()
    if j["phase"]=="public_starting":
        forward(d,release,old,legacy["old_policy"])
    elif j["phase"]=="pre_public":
        restore_before_public(d,old);journal(release,"rolled_back",old);print("V1.4 RESTORED")
    elif j["phase"]=="completed":
        set_release(release);h.Ops(d).verify_public(decode(exact_file(h.STATE,0o600)));print("IOT V15 ALREADY HEALTHY")
    else:
        raise RuntimeError("Release rolled back; review private journal")
def main():
    p=argparse.ArgumentParser()
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--apply",action="store_true")
    g.add_argument("--recover",action="store_true")
    g.add_argument("--check-plan",action="store_true")
    args=p.parse_args()
    release=read_release()
    if args.check_plan:
        print("Release manifest valid");return
    need(os.geteuid()==0,"Run as VPS administrator")
    os.umask(0o077)
    with operation_lock(False):
        d=Docker(config_dir=str(h.b.ROOT/"registry"))
        if args.recover:recover(d,release)
        else:apply(d,release)
if __name__=="__main__":
    try:main()
    except BaseException as e:
        # No raw Docker or credential exceptions in logs.
        print("IoT v1.5 release refused or failed: "+type(e).__name__,file=sys.stderr)
        sys.exit(1)
