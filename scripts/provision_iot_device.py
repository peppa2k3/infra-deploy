#!/usr/bin/env python3
"""Administrator-only device enrollment for the canonical live IoT Compose broker.

The original pinned initializer remains unchanged. This entrypoint solely adds
one device credential and reloads the exact verified existing broker via SIGHUP.
Never starts/stops/recreates a broker or updates its image.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.dont_write_bytecode=True
SRC=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SRC))
from scripts import provision_real_iot as base

ROOT=base.ROOT
PROJECT=base.PROJECT
IMAGE="docker.io/library/eclipse-mosquitto@sha256:fa12172a051310efe5bcb7a6a11b77bd5faacb82cbacd7742aa758bf024fd8e4"
HELPER_SHA="e6d0a39d2c7dca6b13f7d4341c9a42515cc7c1a121a94b081adf473f2ce3bdad"
DOCKER=["docker","--host","unix:///var/run/docker.sock"]

def need(ok,message):
    if not ok: raise base.ProvisionError(message)

def run(args,error="Cannot verify broker identity"):
    return base.run(DOCKER+args,error=error).decode().strip()

def running_broker():
    ids=run(["ps","--filter",f"label=com.docker.compose.project={PROJECT}",
             "--filter","label=com.docker.compose.service=mosquitto","--format","{{.ID}}"]).splitlines()
    need(len(ids)==1 and re.fullmatch(r"[0-9a-f]{12,64}",ids[0]),"Expected exactly one active real IoT broker")
    cid=ids[0]
    # Only necessary metadata fields, never Config.Env, logs or credentials.
    fields=("Id","Name","Config.Image","Image","Config.Labels","State.Running",
            "State.Health.Status","HostConfig.Privileged","HostConfig.ReadonlyRootfs","Mounts")
    fmt="\n".join("{{json ."+field+"}}" for field in fields)
    output=run(["inspect","--type","container","--format",fmt,cid]).splitlines()
    need(len(output)==len(fields),"Unexpected broker inspection")
    try:
        v=dict(zip(fields,[json.loads(x) for x in output]))
        need(type(v["Id"]) is str and v["Id"].startswith(cid)
             and v["Name"]=="/"+PROJECT+"-mosquitto-1" and v["Config.Image"]==IMAGE
             and v["Config.Labels"].get("com.docker.compose.project")==PROJECT
             and v["Config.Labels"].get("com.docker.compose.service")=="mosquitto"
             and v["State.Running"] is True and v["State.Health.Status"]=="healthy"
             and v["HostConfig.Privileged"] is False and v["HostConfig.ReadonlyRootfs"] is True,
             "Running broker differs from pinned production identity")
        local_id=run(["image","inspect","--format","{{.Id}}",IMAGE])
        need(re.fullmatch(r"sha256:[0-9a-f]{64}",local_id) and v["Image"]==local_id,
             "Running broker image ID differs from pinned digest")
        required={
            "/mosquitto/config":str(base.CONF),
            "/mosquitto/certs/ca.crt":str(base.CERTS/"ca.crt"),
            "/mosquitto/certs/server.crt":str(base.CERTS/"server.crt"),
            "/mosquitto/certs/server.key":str(base.CERTS/"server.key")}
        mounts=v["Mounts"]; need(type(mounts) is list,"Invalid broker mounts")
        actual={}
        for m in mounts:
            dest=m["Destination"]
            need(dest not in actual,"Duplicate broker mount destination")
            actual[dest]=m
        need(set(actual)==set(required)|{"/mosquitto/data","/mosquitto/log"},
             "Unexpected broker mount destinations")
        for dest,source in required.items():
            m=actual[dest]
            need(m.get("Type")=="bind" and m.get("Source")==source and m.get("RW") is False,
                 "Running broker config/cert mount differs or is writable")
        data=actual["/mosquitto/data"]; log=actual["/mosquitto/log"]
        need(data.get("Type")=="volume" and data.get("Name")==PROJECT+"_mqtt" and data.get("RW") is True
             and log.get("Type")=="volume" and re.fullmatch(r"[0-9a-f]{64}",log.get("Name",""))
             and log.get("RW") is True,"Running broker data/log mounts differ")
    except (ValueError,TypeError,KeyError,AttributeError) as exc:
        raise base.ProvisionError("Unexpected broker inspection") from None
    return cid

def validate(args):
    base.root_dir(ROOT);base.root_dir(base.BROKER);base.root_dir(base.CONF,mode=0o755);base.root_dir(base.CERTS)
    cfg=base.runtime()
    for name,expected in (("acl",base.ACL),("mosquitto.conf",base.CONFIG)):
        p=base.CONF/name;base.root_file(p,0o644)
        need(p.read_bytes()==expected,"Broker configuration drift; administrator review required")
    for name in ("ca.crt","server.crt"):base.root_file(base.CERTS/name,0o644)
    key=(base.CERTS/"server.key").lstat()
    need(stat.S_ISREG(key.st_mode) and key.st_uid==1883 and key.st_gid==1883 and key.st_nlink==1
         and stat.S_IMODE(key.st_mode)==0o600,"Unsafe broker server key")
    cid=running_broker()
    rows=base.read_password_records()
    need(args.device_id not in rows and len(rows)<17,"Device already enrolled or fleet capacity reached")
    return cfg,cid

def main():
    p=base.SafeArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="mode",required=True)
    add=sub.add_parser("add-device")
    add.add_argument("device_id")
    add.add_argument("--password-stdin",action="store_true")
    add.add_argument("--apply",action="store_true")
    args=p.parse_args()
    try:
        need(os.geteuid()==0,"Run only as host administrator")
        os.umask(0o077)
        need(hashlib.sha256((SRC/"scripts/provision_real_iot.py").read_bytes()).hexdigest()==HELPER_SHA,
             "Original reviewed credential helper differs")
        need(args.device_id!="backend" and base.DEVICE_ID.fullmatch(args.device_id),"Invalid or reserved device ID")
        base.root_dir(ROOT)
        if not args.apply:
            validate(args)
            print("DRY RUN PASS: exact running broker and device slot verified; no changes.")
            return 0
        fd=os.open(ROOT/".provision.lock",os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
        with os.fdopen(fd,"w") as lock:
            st=os.fstat(lock.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,
                 "Unsafe provisioning lock")
            fcntl.flock(lock,fcntl.LOCK_EX)
            cfg,cid=validate(args)
            password=base.read_device_password(args)
            need(password not in cfg.values(),"Device password must differ from service/account credentials")
            need(running_broker()==cid,"Broker changed before credential write")
            base.install_password(IMAGE,"add",args.device_id,password)
            base.read_password_records()
            need(running_broker()==cid,"Credential saved, but broker changed; administrator must verify and reload")
            # Signal only the exact validated broker. SIGHUP reloads credentials
            # from its read-only config directory; no container restart.
            base.run(DOCKER+["kill","--signal","SIGHUP",cid],
                     error="Credential saved, but broker reload failed; administrator must verify and reload")
            print("Device credentials saved; broker reloaded. No container restarted.")
        return 0
    except (base.ProvisionError,OSError,TypeError,ValueError,KeyError,EOFError) as exc:
        print("Provisioning refused: "+(str(exc) if isinstance(exc,base.ProvisionError) else "Invalid host state; review locally"),file=sys.stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
