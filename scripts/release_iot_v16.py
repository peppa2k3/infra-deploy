#!/usr/bin/env python3
"""Apply only the pinned v1.6 S3 Media app image to the live v1.5 audio hotfix stack."""
import argparse,json,os,sys
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts import migrate_iot_v14 as h,release_iot_v15 as prev,release_iot_audio_hotfix as baseline
from scripts.upgrade_control_router import exact_file,operation_lock,sha,BROKER
from infra_deploy.engine import Docker,atomic_write
from infra_deploy.protocol import decode
from control_v2 import model

BASE=baseline.RELEASE
RELEASE={"release":"34c346d56abb23bcc268cf0713b3f2f71e5876ff","images":{"app":"ghcr.io/peppa2k3/iot-platform@sha256:c567ef108c36050e519de5a1abee6fdf5444d5b63453d26f48ea6f3f32a1573d","provisioner":BASE["images"]["provisioner"]}}
ROOT=h.ROOT
ARCHIVE=ROOT/"v16-media-release-archive"
STAGE=ROOT/"v16-media-stage.json"
JOURNAL=ROOT/"v16-media-release-state.json"
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def put(path,obj):atomic_write(path,model.data(obj))
def release(r):h.v.RELEASE=r
def render(policy,r,public):
    release(r);return h.v.compose_plan(policy,r,public=public)
def up(d,path):
    d.run(h.Ops(d).cmd(path)+["up","-d","--no-deps","--no-build","--pull","never","--wait","--wait-timeout","240","app"],300)
def candidate(d):
    release(RELEASE);h.prep.verify_image(d,RELEASE)
    cfg=decode(d.run(["image","inspect",RELEASE["images"]["app"]],30).encode())[0]["Config"]
    labels=cfg.get("Labels",{})
    need(labels.get("org.opencontainers.image.version")=="1.6-s3-media" and labels.get("io.github.peppa2k3.iot-platform.role")=="app","Unexpected app image")
def unchanged(d):
    current=h.inspect(d)
    saved=decode(exact_file(ARCHIVE/"unmodified.json",0o600))
    need(set(current)=={"mongo","mosquitto","provisioner","app"},"Unexpected project resources")
    for key in ("mongo","mosquitto","provisioner"):
        c=current[key];need(c["Id"]==saved[key]["id"] and h.mounts(c)==saved[key]["mounts"],"Unrelated service changed")
        need(c["State"]["Running"] and c["State"]["Health"]["Status"]=="healthy","Unrelated service unhealthy")
def journal(old,phase):
    put(JOURNAL,{"release":RELEASE,"phase":phase,"baseline_sha":sha(model.data(old))})
def archive(d,old):
    need(not ARCHIVE.exists() and not ARCHIVE.is_symlink(),"Existing archive; use --recover")
    ARCHIVE.mkdir(mode=0o700)
    for p in (h.STATE,h.PRIVATE,h.PUBLIC):atomic_write(ARCHIVE/p.name,exact_file(p,0o600))
    atomic_write(ARCHIVE/"broker.py",exact_file(BROKER,0o644))
    x=h.inspect(d)
    put(ARCHIVE/"unmodified.json",{n:{"id":x[n]["Id"],"mounts":h.mounts(x[n])} for n in ("mongo","mosquitto","provisioner")})
def restore(d,old):
    release(BASE)
    need(exact_file(h.STATE,0o600)==model.data(old),"Baseline state changed")
    need(exact_file(h.PUBLIC,0o600)==exact_file(ARCHIVE/h.PUBLIC.name,0o600),"Baseline plan changed")
    need(exact_file(BROKER,0o644)==exact_file(ARCHIVE/"broker.py",0o600),"Guard changed")
    unchanged(d);up(d,h.PUBLIC);h.Ops(d).verify_public(old);journal(old,"rolled_back")
def forward(d,old,policy):
    candidate(d);unchanged(d)
    # Use current profile snapshot, not the historical prior release's value.
    profile_sha=h.m.fixed_snapshot(h.m.PROFILE,h.m.narrow(policy))[0]
    new={**old,"release":RELEASE,"phase":"public_starting","profile_sha":profile_sha}
    for path,public in ((h.PRIVATE,False),(h.PUBLIC,True)):
        newplan=render(policy,RELEASE,public)
        oldplan=render(policy,BASE,public)
        need({**newplan,"services":{k:v for k,v in newplan["services"].items() if k!="app"}}=={**oldplan,"services":{k:v for k,v in oldplan["services"].items() if k!="app"}},"Unrelated topology change")
        put(path,newplan)
    release(RELEASE)
    atomic_write(BROKER,prev.broker_bytes());os.chmod(BROKER,0o644)
    put(h.STATE,new)
    up(d,h.PUBLIC)
    h.Ops(d).verify_public(new);unchanged(d)
    put(h.STATE,{**new,"phase":"completed"});journal(old,"completed")
    print("IOT V16 MEDIA RELEASE PASS",flush=True)
def apply(d):
    old=decode(exact_file(h.STATE,0o600))
    if old["release"]==RELEASE and old["phase"]=="completed":
        release(RELEASE);h.Ops(d).verify_public(old);print("IOT V16 MEDIA RELEASE ALREADY HEALTHY");return
    need(old["release"]==BASE and old["phase"]=="completed","Expected v1.5 audio hotfix active")
    release(BASE);h.Ops(d).verify_public(old)
    legacy,_=h.snapshot();policy=legacy["old_policy"]
    d.run(["pull",RELEASE["images"]["app"]],600);candidate(d)
    release(BASE);need(exact_file(BROKER,0o644)==prev.broker_bytes(),"Unexpected prior reservation guard")
    archive(d,old);journal(old,"pre_public")
    put(STAGE,render(policy,RELEASE,False))
    print("IoT v1.6: starting app-only upgrade; Mongo and MQTT retained",flush=True)
    try:
        up(d,STAGE)
        d.run(h.Ops(d).cmd(STAGE)+["exec","-T","app","node","-e",h.OWNER],60)
        unchanged(d)
    except BaseException:
        restore(d,old);raise RuntimeError("Private test failed; prior v1.5 audio hotfix restored")
    journal(old,"public_starting");forward(d,old,policy)
def recover(d):
    old=decode(exact_file(ARCHIVE/h.STATE.name,0o600))
    j=decode(exact_file(JOURNAL,0o600))
    need(j["release"]==RELEASE and j["baseline_sha"]==sha(model.data(old)),"Unexpected recovery journal")
    if j["phase"]=="pre_public":restore(d,old);print("Prior v1.5 audio hotfix restored")
    elif j["phase"]=="public_starting":forward(d,old,h.snapshot()[0]["old_policy"])
    elif j["phase"]=="completed":apply(d)
    else:raise RuntimeError("Release rolled back; inspect journal")
def main():
    p=argparse.ArgumentParser();g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--apply",action="store_true");g.add_argument("--recover",action="store_true");g.add_argument("--check-plan",action="store_true")
    a=p.parse_args()
    if a.check_plan:
        need(BASE["images"]["provisioner"]==RELEASE["images"]["provisioner"] and BASE["images"]["app"]!=RELEASE["images"]["app"],"Expected app-only upgrade")
        print("App-only manifest PASS");return
    need(os.geteuid()==0,"Administrator required")
    os.umask(0o077)
    with operation_lock(False):
        d=Docker(config_dir=str(h.b.ROOT/"registry"))
        if a.recover:recover(d)
        else:apply(d)
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("IoT v1.6 media release refused or failed: "+type(e).__name__,file=sys.stderr);sys.exit(1)
