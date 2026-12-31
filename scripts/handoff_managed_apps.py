#!/usr/bin/env python3
"""One-time admin-approved migration of the two live projects to existing deploy account.

Copies only application-local state/config and secrets onto the same host.
Preserves all running containers, volumes, bind paths, keys, DNS and Traefik.
"""
import argparse
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts import release_iot_v16 as io, release_profile_v13 as profile, migrate_iot_v14 as h
from scripts.upgrade_control_router import exact_file, operation_lock, BROKER
from infra_deploy.engine import Docker, atomic_write
from control_v2.broker import Broker
from control_v2 import model
from scripts import managed_app_release as managed

SRC=Path(__file__).resolve().parent
TARGET=Path("/home/deploy/managed-apps-v1")
READY=TARGET/"ready"
LEGACY_GUARD='                self.iot_real_reservation(r)\n'
FREEZE='                require(r["app"] not in ("personal-profile","iot-platform"),"Transferred to deploy account; use managed app control")\n'


def need(ok,msg):
    if not ok:raise RuntimeError(msg)


def new_broker(old):
    src=old.decode()
    need(src.count(LEGACY_GUARD)==1 and FREEZE not in src,"Unexpected installed broker entry")
    out=src.replace(LEGACY_GUARD,FREEZE+LEGACY_GUARD).encode()
    compile(out,"broker.py","exec")
    return out


def ids(d,project):
    # Read IDs and only mount metadata, never full environment information.
    result={}
    for cid in d.run(["ps","-aq","--filter","label=com.docker.compose.project="+project],30).splitlines():
        row=json.loads(d.run(["inspect","--format",'{"id":{{json .Id}},"name":{{json .Name}},"mounts":{{json .Mounts}}}',cid],30))
        need(row["name"] not in result,"Duplicate container")
        row["mounts"]=managed.canonical_mounts(row["mounts"])
        result[row["name"]]=row
    return result


def deploy_identity():
    u=pwd.getpwnam("deploy")
    need(u.pw_uid==1001 and u.pw_dir=="/home/deploy","Unexpected deploy account")
    groups=subprocess.check_output(["/usr/bin/id","-Gn","deploy"],text=True).split()
    need("docker" in groups,"deploy must already be Docker-enabled")
    st=Path(u.pw_dir).lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==u.pw_uid and not st.st_mode&0o022,"Unsafe deployment home")
    return u


def put(path,raw,u):
    atomic_write(path,raw);os.chown(path,u.pw_uid,u.pw_gid,follow_symlinks=False);os.chmod(path,0o600)


def verify_owner_path(p,u,directory=False):
    s=p.lstat()
    need((stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)) and s.st_uid==u.pw_uid
         and not s.st_mode&0o077 and (directory or s.st_nlink==1),"Unexpected handoff permission")


def collect(d):
    b=Broker(docker=d)
    binding=b.enrolled("personal-profile")
    ctl=b.controller(binding)
    at=ctl.load_state()
    need(at["current"]==profile.NEW and at["pending"] is None,"Profile must be settled v1.3")
    ctl.route_mark=managed.marker(profile.NEW["images"]["web"])
    ctl.check_route(ctl.spec["health_url"],ctl.spec["health_timeout"])
    need(profile.inspect(ctl,"web","{{.Config.Image}}")==profile.NEW["images"]["web"],"Profile web differs")
    profile.database(ctl)
    pdir=ctl.config
    cur=json.loads(exact_file(h.STATE,0o600))
    io.release(io.RELEASE)
    need(cur["release"]==io.RELEASE and cur["phase"]=="completed","IoT must be settled v1.6")
    h.Ops(d).verify_public(cur)
    return {
        "personal-profile":{
            "template.json":exact_file(pdir/"compose.yml",0o600),
            "runtime.env":exact_file(pdir/"runtime.env",0o600),
            "state.json":model.data(at),
        },
        "iot-platform":{
            "template.json":exact_file(h.PUBLIC,0o600),
            "runtime.env":exact_file(h.ROOT/"runtime.env",0o600),
            "v14.env":exact_file(h.ENV,0o600),
            "state.json":model.data({"current":io.RELEASE,"previous":io.BASE,"pending":None}),
        },
    }


def as_deploy(app,bootstrap=False):
    cmd=["/usr/sbin/runuser","-u","deploy","--","/usr/bin/python3","-I","-B",str(TARGET/"managed_app_release.py")]
    if bootstrap:cmd.append("--bootstrap-status")
    result=subprocess.run(cmd,input=managed.data({"op":"status","app":app}),stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,timeout=150,check=False)
    if result.returncode:
        # Output from runner is bounded Refused/phase diagnostics only, no raw Docker output.
        msg=result.stderr.decode(errors="replace").strip().splitlines()[-1:]
        raise RuntimeError("Deploy account check failed: "+app+" "+(msg[0][:160] if msg else "unknown"))
    return json.loads(result.stdout)


def migrate_staged_runner(path,desired):
    snippet = """import hashlib, os, pathlib, stat, sys, tempfile
p=pathlib.Path(sys.argv[1])
s=p.lstat()
if not (stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and not s.st_mode&0o077):
    sys.exit(1)
old=p.read_bytes()
if hashlib.sha1(b"blob "+str(len(old)).encode()+b"\\0"+old).hexdigest()!="5334d9c9f1aec7af82966213f9ffddde07af7021":
    sys.exit(1)
new=sys.stdin.buffer.read(1048577)
if len(new)>1048576:
    sys.exit(1)
compile(new,str(p),"exec")
fd,tmp=tempfile.mkstemp(prefix=".runner-",dir=p.parent)
try:
    with os.fdopen(fd,"wb") as f:
        f.write(new);f.flush();os.fsync(f.fileno())
    os.replace(tmp,p)
    d=os.open(p.parent,os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
finally:
    if os.path.exists(tmp):os.unlink(tmp)
"""
    r=subprocess.run(["/usr/sbin/runuser","-u","deploy","--","/usr/bin/python3","-I","-B","-c",snippet,str(path)],
                     input=desired,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    need(r.returncode==0,"Staged runner does not match exact prior handoff")


def staged(u,configs):
    if TARGET.exists() or TARGET.is_symlink():
        verify_owner_path(TARGET,u,True)
        need(not READY.exists() and not READY.is_symlink(),"Existing ready handoff")
        verify_owner_path(TARGET/"managed_app_release.py",u)

        for app,files in configs.items():
            verify_owner_path(TARGET/app,u,True)
            for name,raw in files.items():
                p=TARGET/app/name;verify_owner_path(p,u)
                need(p.read_bytes()==raw,"Staged app configuration changed")
        # Retry the exact staged v1 runner from the first attempt; update it as
        # deploy, never as root in a deploy-owned directory.
        runner=TARGET/"managed_app_release.py"
        desired=(SRC/"managed_app_release.py").read_bytes()
        if runner.read_bytes()!=desired:
            migrate_staged_runner(runner,desired)
            verify_owner_path(runner,u)
            need(runner.read_bytes()==desired,"Staged runner upgrade failed")
        return
    tmp=Path(tempfile.mkdtemp(prefix=".managed-apps-",dir=TARGET.parent))
    try:
        put(tmp/"managed_app_release.py",(SRC/"managed_app_release.py").read_bytes(),u)
        for app,files in configs.items():
            folder=tmp/app;folder.mkdir(mode=0o700)
            for name,raw in files.items():put(folder/name,raw,u)
            os.chown(folder,u.pw_uid,u.pw_gid)
        os.chown(tmp,u.pw_uid,u.pw_gid)
        os.rename(tmp,TARGET)
        fd=os.open(TARGET.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        # Only unpublished temp directory owned by this invocation; leave it
        # untouched if publication already succeeded.
        if tmp.exists():
            import shutil
            shutil.rmtree(tmp)


def run():
    need(os.geteuid()==0,"Administrator required for one-time handoff")
    os.umask(0o077)
    u=deploy_identity()
    with operation_lock(False):
        d=Docker(config_dir=str(h.b.ROOT/"registry"))
        io.release(io.RELEASE)
        old=io.prev.broker_bytes(); frozen=new_broker(old)
        installed=exact_file(BROKER,0o644)
        if installed==frozen and READY.is_file():
            verify_owner_path(READY,u)
            for app in managed.APPS:as_deploy(app)
            print("MANAGED APPS ALREADY OWNED BY DEPLOY")
            return
        need(installed in (old,frozen),"Installed legacy control guard differs")
        # If interrupted after freezing, restore only exact prior bytes before
        # validation; no deployment or service mutation is performed.
        if installed==frozen:
            need(not READY.exists() and TARGET.is_dir(),"Incomplete handoff differs")
            atomic_write(BROKER,old);os.chmod(BROKER,0o644)
        configs=collect(d)
        before={app:ids(d,v[0]) for app,v in managed.APPS.items()}
        staged(u,configs)
        for app in managed.APPS:
            rsp=as_deploy(app,True)
            need(rsp["status"]=="healthy","Unexpected deployment account result")
            print("DEPLOY ACCOUNT STATUS PASS: "+app,flush=True)
        after={app:ids(d,v[0]) for app,v in managed.APPS.items()}
        for app in managed.APPS:
            need(before[app].keys()==after[app].keys(),"Container set changed: "+app)
            for name,row in before[app].items():
                need(row["id"]==after[app][name]["id"],"Container identity changed: "+name)
                need(row["mounts"]==after[app][name]["mounts"],"Mount configuration changed: "+name)
        # Prevent legacy CI from targeting stale root-owned journals. No
        # account, SSH, sudo or filesystem-ownership change elsewhere.
        try:
            atomic_write(BROKER,frozen);os.chmod(BROKER,0o644)
            h.old_guard.verify_no_serve_processes()
            put(READY,b"deploy-owned v1\n",u)
        except BaseException:
            atomic_write(BROKER,old);os.chmod(BROKER,0o644)
            raise
        print("UNIVERSAL DEPLOY HANDOFF PASS: profile + IoT, all existing containers retained",flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apply",required=True,action="store_true")
    p.parse_args()
    try:run()
    except Exception as exc:
        print("Handoff refused or failed: "+(str(exc) if type(exc) is RuntimeError else type(exc).__name__),file=sys.stderr)
        sys.exit(1)
