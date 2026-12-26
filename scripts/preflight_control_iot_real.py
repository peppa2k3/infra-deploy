#!/usr/bin/env python3
"""Read-only exact demo-to-real capacity/binding preflight; NOT an installer."""
import argparse
import os
import re
import stat
from pathlib import Path
import shutil
import sys

sys.dont_write_bytecode = True
SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SRC))
from scripts import upgrade_control_iot as demo
from scripts import bootstrap_control as b
from scripts import bootstrap_pilot as h
from scripts.upgrade_control_router import exact_file, operation_lock, sha
from control_v2 import model, iot_real_candidate as real
from control_v2.broker import Broker
from infra_deploy.protocol import decode, permitted_release, Rejected
from infra_deploy.engine import Docker

DEMO_RELEASE = {"release":"95bbb6d43009f5d3def7292b41cd53cb70ec0c74",
                "images":{"web":"ghcr.io/peppa2k3/iot-platform@sha256:59a8104dd3772c627786fbbb0c654e14e406cbcda0d2c26ebeab69f68742f940"}}


def snapshot(old,new):
    """Use original broker binding/template contract, comparing both managed apps."""
    h.need(set(x.name for x in (b.ROOT/"apps").iterdir())=={"personal-profile",real.APP},
           "Expected exactly profile and IoT demo; refuse unknown enrollment")
    h.need(set(x.name for x in (b.STATE/"releases").iterdir())=={"personal-profile",real.APP},
           "Unexpected release state")
    out={}
    for p in ("personal-profile",real.APP):
        a=b.ROOT/"apps"/p; cfg=a/"staging"; state=b.STATE/"releases"/p/"staging"
        for d in (a,cfg,state.parent,state): h.need(h.check_dir(d,private=True),"Unexpected app metadata directory")
        alias=new["aliases"][p]
        binding=model.binding(new,p,alias["repo"],alias["template"])
        compose,spec=model.render(new,binding)
        expected={a/"binding.json":model.data(binding),cfg/"compose.yml":model.data(compose),cfg/"manifest.json":model.data(spec)}
        for path,raw in expected.items(): h.need(exact_file(path,0o600)==raw,"Existing template drift")
        env=exact_file(cfg/"runtime.env",0o600,4096)
        h.need(exact_file(cfg/"runtime.sha256",0o600,128)==(sha(env)+"\n").encode(),"Runtime drift")
        if p==real.APP: h.need(env==b"","Demo runtime must be empty")
        journal=decode(exact_file(state/"state.json",0o600))
        h.need(type(journal) is dict and set(journal)=={"current","previous","pending"} and
               journal["current"] is not None and journal["pending"] is None,"Both managed apps must have a completed release")
        for item in (journal["current"],journal["previous"]):
            if item is not None: permitted_release(item,spec)
        if p==real.APP: h.need(journal["current"]==DEMO_RELEASE,"Live demo revision differs; review a new migration")
        release_env="".join(f'{spec["images"][k]["variable"]}={v}\n' for k,v in sorted(journal["current"]["images"].items())).encode()
        h.need(exact_file(state/"release.env",0o600)==release_env,"Managed release environment drift")
        for f in (*expected,cfg/"runtime.env",cfg/"runtime.sha256",state/"state.json",state/"release.env"):
            out[f]=sha(exact_file(f,0o600))
    return out


def requirement(p):
    mem=model.TYPES["profile-pg-v1"][0]+real.MEM
    cpu=model.TYPES["profile-pg-v1"][1]+real.CPU
    return mem,cpu,mem+p["reserve_mib"],p["min_free_mib"]+2048


def capacity(p, available, total, cpus, free):
    managed,cpu,ram,disk=requirement(p)
    print(f"CAPACITY: managed memory {managed}/{p['memory_mib']} MiB (candidate requires exact {managed}); "
          f"CPU {cpus*1000}/{cpu}m; available RAM {available}/{ram} MiB; disk {free}/{disk} MiB")
    h.need(p["memory_mib"]==1536 and p["cpu_millis"]==2000 and p["max_apps"]==2,
           "Unexpected installed quota; candidate requires reviewed exact 2048 MiB / 2000m policy")
    h.need(cpus*1000>=cpu,"Insufficient CPUs for combined workload limits")
    h.need(total>=ram and available>=ram,"Insufficient available RAM for candidate, profile growth and reserve")
    h.need(free>=disk,"Insufficient disk margin for isolated candidate, demo rollback and data")
    # A no-interruption private candidate overlaps with the existing demo cap.
    # No unverified credit and no implicit maintenance cutover on a two-CPU VPS.
    demo_mem,demo_cpu=model.TYPES["web8080-v1"]
    h.need(cpus*1000>=cpu+demo_cpu, "Overlap-based preflight requires at least 3 logical CPUs")
    h.need(available>=ram+demo_mem and total>=ram+demo_mem,
           f"Overlap-based preflight requires {ram+demo_mem} MiB available RAM")


def verify_provisioning(root):
    """Check fixed path, ownership, configuration digests and runtime format. Never print secrets."""
    for d in (root,root/"mqtt",root/"mqtt/config",root/"mqtt/certs"):
        h.check_parents(d);h.need(h.check_dir(d,private=d.name!="config"),"Missing preprovision directory")
    runtime=exact_file(root/"runtime.env",0o600,4096)
    h.need(exact_file(root/"runtime.sha256",0o600,128)==(sha(runtime)+"\n").encode(),"Candidate runtime hash drift")
    names=("MONGO_PASSWORD","MONGO_APP_PASSWORD","MQTT_PASSWORD","JWT_SECRET","ADMIN_USER","ADMIN_PASSWORD")
    lines=runtime.decode("ascii").splitlines()
    h.need(len(lines)==len(names),"Unexpected candidate runtime fields")
    secrets=[]
    for name,line in zip(names,lines):
        prefix=name+"="
        h.need(line.startswith(prefix),"Unexpected candidate runtime fields")
        value=line[len(prefix):]
        if name=="ADMIN_USER": h.need(value=="iot-admin","Unexpected admin username")
        else:
            h.need(re.fullmatch(r"[0-9a-f]{64}",value) is not None,"Candidate credential format invalid")
            secrets.append(value)
    h.need(len(set(secrets))==5,"Candidate credentials must be distinct")
    configs=((root/"mongo-init.js",real.MONGO_INIT_SHA256),
             (root/"mqtt/config/mosquitto.conf",real.MQTT_CONFIG_SHA256),
             (root/"mqtt/config/acl",real.MQTT_ACL_SHA256))
    for path,digest in configs:
        h.need(sha(exact_file(path,0o644))==digest,"Candidate fixed configuration differs")
    conf=root/"mqtt/config"
    h.need({x.name for x in conf.iterdir()}=={"mosquitto.conf","acl","passwd"},"Unexpected broker configuration members")
    for path in (conf/"passwd",root/"mqtt/certs/server.key"):
        h.check_parents(path);st=path.lstat()
        h.need(stat.S_ISREG(st.st_mode) and st.st_uid==1883 and st.st_gid==1883 and
               stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and 0<st.st_size<=131072,"Unsafe broker credential file")
    for path in (root/"mqtt/certs/ca.crt",root/"mqtt/certs/server.crt"):
        exact_file(path,0o644)
    h.run(["/usr/bin/openssl","verify","-x509_strict","-purpose","sslserver","-verify_hostname",real.DOMAIN,
           "-CAfile",str(root/"mqtt/certs/ca.crt"),str(root/"mqtt/certs/server.crt")])
    h.run(["/usr/bin/openssl","x509","-checkend","604800","-noout","-in",str(root/"mqtt/certs/server.crt")])
    certkey=h.run(["/usr/bin/openssl","x509","-noout","-pubkey","-in",str(root/"mqtt/certs/server.crt")])
    serverkey=h.run(["/usr/bin/openssl","pkey","-in",str(root/"mqtt/certs/server.key"),"-pubout"])
    h.need(certkey and certkey==serverkey,"Candidate certificate and server key differ")

def preflight_locked(require_provisioned=True, *, maintenance=False, retry_release=None):
    """Read-only exact checks; caller holds existing operation lock."""
    # Reuse exact installed-file/key/sudo verification while requiring BOTH active bindings.
    previous=demo.profile_snapshot
    try:
        demo.profile_snapshot=snapshot
        old,p,is_new,marker_ok,*_=demo.verify()
    finally:
        demo.profile_snapshot=previous
    h.need(is_new and marker_ok,"IoT demo alias must already be enrolled")
    d=Docker(config_dir=str(b.ROOT/"registry"))
    root=d.run(["info","--format","{{.DockerRootDir}}"],30).strip()
    h.need(root.startswith("/") and Path(root).is_dir(),"Cannot inspect Docker storage")
    free=min(shutil.disk_usage(x).free for x in (b.ROOT,b.STATE,Path(root)))//(1024*1024)
    m={}
    for line in Path("/proc/meminfo").read_text().splitlines():
        k,_,v=line.partition(":")
        if k in ("MemTotal","MemAvailable"): m[k]=int(v.split()[0])//1024
    if maintenance:
        from control_v2 import iot_phase_capacity as phases
        # Never substitute idle-load estimates for verified hard limits. The
        # settled init/migrate one-shots are provably NOT running, and the
        # transaction stops only the old demo before starting real services.
        h.need(p["reserve_mib"]>=512,"Maintenance requires at least 512 MiB reserve")
        phases.validate_live_projects(p,d)
        phases.measure_host_capacity(p,d,"before_stop")
    else:
        capacity(p,m.get("MemAvailable",0),m.get("MemTotal",0),len(os.sched_getaffinity(0)),free)
    broker=Broker(root=b.ROOT,state=b.STATE,docker=d)
    broker.check_routes(model.binding(p,real.APP,real.APP,"web8080-v1"),True)
    # Initial admission forbids every candidate resource. Retry admission
    # allows only the exact stopped private candidate from the verified
    # rollback journal, including its own retained volumes.
    if retry_release is not None:
        h.need(maintenance and require_provisioned,"Retry requires maintenance and provisioning")
        from scripts.iot_retry_resources import validate_stopped_candidate
        validate_stopped_candidate(p,retry_release,d,Path(real.BASE))
    else:
        for args in (["ps","-a","--format","{{.Names}}"],["volume","ls","--format","{{.Name}}"],["network","ls","--format","{{.Name}}"]):
            names=d.run(args,30).splitlines()
            h.need(not any(x==real.PROJECT or x.startswith((real.PROJECT+"-",real.PROJECT+"_")) for x in names),
                   "Candidate resources already exist; operator review")
    # Detect active host port even when Docker does not publish via a userland proxy:
    # Docker inspect published ports plus host TCP socket table.
    for cid in d.run(["ps","-q"],30).splitlines():
        ports=decode(d.run(["inspect","--type","container","--format","{{json .NetworkSettings.Ports}}",cid],30).encode()) or {}
        h.need(not any(v.get("HostPort")=="8883" for item in ports.values() if item for v in item),"Host TCP 8883 already published")
    for proc in (Path("/proc/net/tcp"),Path("/proc/net/tcp6")):
        if proc.exists():
            h.need(not any(line.split()[1].split(":")[-1]=="22B3" and line.split()[3]=="0A"
                           for line in proc.read_text().splitlines()[1:]),"Host TCP 8883 currently listening")
    if require_provisioned:
        verify_provisioning(Path(real.BASE))
    return p


def preflight():
    h.need(os.geteuid()==0,"Run read-only review from trusted admin checkout with sudo")
    h.need((b.STATE/"lock").is_file(),"Expected existing control operation lock")
    with operation_lock(False):
        preflight_locked()
        print("PREFLIGHT PASS (capacity + exact current state + route + port). No policy, bindings, services or credentials changed.")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.parse_args()
    try: preflight()
    except (h.Refused,Rejected,OSError,TypeError,ValueError,KeyError) as exc:
        p.exit(1,"Preflight refused: "+str(exc)+"\n")


if __name__=="__main__": main()
