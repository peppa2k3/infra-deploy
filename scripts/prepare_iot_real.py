#!/usr/bin/env python3
"""Root-only private candidate preparation. Never activates a public route."""
import argparse
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts import preflight_control_iot_real as pre
from scripts import bootstrap_control as b, bootstrap_pilot as h
from scripts.upgrade_control_router import exact_file, operation_lock, sha
from control_v2 import model, iot_real_candidate as real
from infra_deploy.engine import Docker, atomic_write
from infra_deploy.protocol import decode, Rejected

COMPOSE="candidate-compose.json"
STATE="candidate-state.json"
# The exact app source commit/image must be approved and verified by the admin.
OWNER_CHECK = """const origin=process.env.SITE_ORIGIN;
(async()=>{
 const health=await fetch('http://127.0.0.1:8080/health');
 if(!health.ok)throw Error();
 const login=await fetch('http://127.0.0.1:8080/api/auth/login',{
 method:'POST',headers:{'Content-Type':'application/json',Origin:origin},
 body:JSON.stringify({username:process.env.ADMIN_USER,password:process.env.ADMIN_PASSWORD})});
 if(!login.ok)throw Error();
 const c=login.headers.get('set-cookie');
 if(!c)throw Error();
 const me=await fetch('http://127.0.0.1:8080/api/auth/me',{headers:{Cookie:c.split(';')[0]}});
 if(!me.ok)throw Error();
 const u=await me.json();
 if(u.username!==process.env.ADMIN_USER||u.role!=='admin'||u.demo===true)throw Error();
})().catch(()=>{process.exitCode=1});"""

def compose_cmd(root):
    return ["compose","--project-name",real.PROJECT,"--project-directory",str(root),
            "--env-file",str(root/"runtime.env"),"-f",str(root/COMPOSE)]

def journal(policy,release,compose,phase):
    return {"version":1,"release":release,"policy_sha256":sha(model.data(policy)),
            "compose_sha256":sha(compose),"phase":phase}

def checked_candidate(policy,root,require_provisioned=True):
    h.check_parents(root);h.need(h.check_dir(root,private=True),"Unsafe candidate state root")
    if require_provisioned:pre.verify_provisioning(root)
    state=decode(exact_file(root/STATE,0o600))
    h.need(type(state) is dict and state.get("phase") in ("preparing","staged","ready","failed","stopped"),"Unexpected candidate journal")
    release=state.get("release")
    compose=model.data(real.compose_plan(policy,release)[0])
    h.need(exact_file(root/COMPOSE,0o600)==compose,"Candidate Compose drift")
    h.need(state==journal(policy,release,compose,state["phase"]),"Candidate journal drift")
    return state,compose

def read_candidate(policy,root=Path(real.BASE)):
    state,_=checked_candidate(policy,root)
    h.need(state["phase"]=="ready","Candidate not ready")
    return state["release"]

def check_private_runtime(policy,release,docker):
    expected=real.compose_plan(policy,release)[0]["services"]
    ids=docker.run(["ps","-aq","--filter","label=com.docker.compose.project="+real.PROJECT],30).splitlines()
    seen=set()
    for cid in ids:
        obj=decode(docker.run(["inspect",cid],30).encode())[0]
        labels=obj["Config"]["Labels"]
        service=labels.get("com.docker.compose.service")
        h.need(service in expected and service not in seen and obj["Config"]["Image"]==expected[service]["image"]
            and labels.get("com.docker.compose.project")==real.PROJECT and labels.get("traefik.enable")=="false"
            and not any(x.startswith("traefik.http.") or x.startswith("traefik.tcp.") for x in labels)
            and not any((obj.get("HostConfig",{}).get("PortBindings") or {}).values())
            and set(obj["NetworkSettings"]["Networks"])=={real.PROJECT+"_app"}
            and obj["State"]["Running"] and obj["State"]["Health"]["Status"]=="healthy",
            "Candidate runtime was not isolated and healthy")
        host=obj["HostConfig"]; mem,cpu=real.CAPS[service]
        h.need(host.get("Memory")==mem*1024*1024 and host.get("NanoCpus")==cpu*1000000
               and host.get("PidsLimit")==expected[service]["pids_limit"] and host.get("Privileged") is False,
               "Private candidate resource/capability limits differ")
        seen.add(service)
    h.need(seen==set(expected),"Missing candidate service")
    network=decode(docker.run(["network","inspect",real.PROJECT+"_app"],30).encode())[0]
    h.need(network["Name"]==real.PROJECT+"_app" and network["Internal"] is True
        and network["Labels"].get("com.docker.compose.project")==real.PROJECT,
        "Unexpected candidate internal network")

def guarded_stop(policy,docker,root=Path(real.BASE)):
    state,compose=checked_candidate(policy,root,require_provisioned=False)
    expected={name:svc["image"] for name,svc in real.compose_plan(policy,state["release"])[0]["services"].items()}
    ids=docker.run(["ps","-aq","--filter","label=com.docker.compose.project="+real.PROJECT],30).splitlines()
    seen=set()
    for cid in ids:
        obj=decode(docker.run(["inspect",cid],30).encode())[0]
        labels=obj["Config"]["Labels"]
        service=labels.get("com.docker.compose.service")
        h.need(service in expected and service not in seen and obj["Config"]["Image"]==expected[service]
               and labels.get("com.docker.compose.project")==real.PROJECT,"Unexpected candidate container; refuse stop")
        seen.add(service)
    if ids:
        docker.run(compose_cmd(root)+["stop","app","mosquitto","mongo"],120)
    atomic_write(root/STATE,model.data(journal(policy,state["release"],compose,"stopped")))

stop_private_locked=guarded_stop

def verify_image(docker,release):
    ref=release["images"]["app"]
    info=decode(docker.run(["image","inspect",ref],30).encode())[0]
    config=info["Config"]
    labels=config.get("Labels",{})
    # Docker pull by immutable digest verifies the registry manifest; inspect
    # the same digest instead of relying on RepoDigests order/index shape.
    h.need(info.get("Os")=="linux" and info.get("Architecture")=="amd64" and labels.get("org.opencontainers.image.revision")==release["release"]
          and labels.get("org.opencontainers.image.source")=="https://github.com/peppa2k3/iot-platform"
          and config.get("User")=="1000:1000"
          and config.get("Entrypoint")==["node","/app/src/index.js","--serve-ui"],
          "Pulled image identity or production entrypoint differs")

def stage_locked(policy,release,docker,root=Path(real.BASE)):
    """Pull and verify exact images without starting a single candidate service."""
    compose=model.data(real.compose_plan(policy,release)[0])
    pre.verify_provisioning(root)
    if any(f.exists() or f.is_symlink() for f in (root/COMPOSE,root/STATE)):
        # A dry admission check after pulls may have refused a previously
        # staged candidate. Exact staged metadata with no containers can be
        # safely replayed without prompting again or changing any resource.
        state,old=checked_candidate(policy,root)
        h.need(state["phase"]=="staged" and state["release"]==release and old==compose,
               "Candidate metadata already exists; explicit recovery required")
        h.need(not docker.run(["ps","-aq","--filter","label=com.docker.compose.project="+real.PROJECT],30).strip(),
               "Unexpected existing candidate resources")
        verify_image(docker,release)
        return
    # Both immutable snapshots written before any Docker operation. Orphaned
    # files on a crash are intentionally refused; no public state is affected.
    atomic_write(root/COMPOSE,compose)
    atomic_write(root/STATE,model.data(journal(policy,release,compose,"preparing")))
    cmd=compose_cmd(root)
    try:
        docker.run(cmd+["pull"],600)
        verify_image(docker,release)
        h.need(not docker.run(["ps","-aq","--filter","label=com.docker.compose.project="+real.PROJECT],30).strip(),
               "Unexpected candidate resources before startup")
        atomic_write(root/STATE,model.data(journal(policy,release,compose,"staged")))
    except BaseException:
        atomic_write(root/STATE,model.data(journal(policy,release,compose,"failed")))
        raise


def start_staged_locked(policy,release,docker,root=Path(real.BASE), *, retry=False):
    """Start the already verified candidate in the caller's admitted phase."""
    state,compose=checked_candidate(policy,root)
    h.need(state["phase"]==("stopped" if retry else "staged") and state["release"]==release,"Candidate not staged or verified stopped")
    if retry:
        from scripts.iot_retry_resources import validate_stopped_candidate
        validate_stopped_candidate(policy,release,docker,root)
    cmd=compose_cmd(root)
    try:
        atomic_write(root/STATE,model.data(journal(policy,release,compose,"preparing")))
        verify_image(docker,release)
        if not retry:
            h.need(not docker.run(["ps","-aq","--filter","label=com.docker.compose.project="+real.PROJECT],30).strip(),
                   "Unexpected candidate resources before startup")
        print("PRIVATE START: waiting for isolated Mongo/MQTT/app health (up to 300s).",flush=True)
        docker.run(cmd+["up","-d","--wait","--wait-timeout","300","--no-build","--pull","never"],360)
        print("PRIVATE HEALTH PASS: validating exact resources and owner auth.",flush=True)
        check_private_runtime(policy,release,docker)
        docker.run(cmd+["exec","-T","app","node","-e",OWNER_CHECK],60)
        atomic_write(root/STATE,model.data(journal(policy,release,compose,"ready")))
    except BaseException:
        try:
            print_candidate_status(docker)
        except Exception:
            pass
        # Stop only candidate resources; calling transaction restores any
        # stopped demo. Preserve all volumes for administrator review.
        try:
            atomic_write(root/STATE,model.data(journal(policy,release,compose,"failed")))
            guarded_stop(policy,docker,root)
        except Exception:
            pass
        raise


def print_candidate_status(docker):
    # Compact Docker state projection: never print Config.Env or Health.Log,
    # logs, runtime credentials, error strings, or MQTT payloads.
    ids=docker.run(["ps","-aq","--filter","label=com.docker.compose.project="+real.PROJECT],30).splitlines()
    for cid in ids:
        if len(cid) not in range(12,65) or any(c not in "0123456789abcdef" for c in cid):
            continue
        fmt='{{json .Config.Labels}}\n{{json .State.Status}}\n{{json .State.ExitCode}}\n{{json .State.OOMKilled}}\n{{json (index .State "Health")}}'
        items=docker.run(["inspect","--format",fmt,cid],30).splitlines()
        if len(items)!=5: continue
        import json
        labels,status,exit_code,oom,health=[json.loads(x) for x in items]
        name=labels.get("com.docker.compose.service")
        if labels.get("com.docker.compose.project")!=real.PROJECT or name not in real.CAPS: continue
        status=status if status in ("created","running","exited","dead","restarting","paused","removing") else "unknown"
        health=health.get("Status") if isinstance(health,dict) else None
        health=health if health in ("starting","healthy","unhealthy") else "none"
        print(f"CANDIDATE {name}: status={status}, health={health}, exit={exit_code if type(exit_code) is int else 'unknown'}, OOM={oom is True}",flush=True)

def prepare_locked(policy,release,docker,root=Path(real.BASE)):
    # Standalone private overlap path retains its original stricter admission.
    stage_locked(policy,release,docker,root)
    start_staged_locked(policy,release,docker,root)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release",required=True)
    parser.add_argument("--image",required=True)
    parser.add_argument("--apply",action="store_true")
    args=parser.parse_args()
    try:
        h.need(os.geteuid()==0,"Root administrator required")
        h.need((b.STATE/"lock").is_file(),"Existing control lock required")
        with operation_lock(False):
            policy=pre.preflight_locked()
            release={"release":args.release,"images":{"app":args.image}}
            real.compose_plan(policy,release)
            if args.apply:
                prepare_locked(policy,release,Docker(config_dir=str(b.ROOT/"registry")))
                print("PRIVATE CANDIDATE READY: no public route, port, policy or demo change.")
            else:
                print("DRY RUN PASS: private prepare only; no files or Docker resources changed.")
    except (h.Refused,Rejected,OSError,ValueError,KeyError,TypeError):
        parser.exit(1,"Private prepare refused or failed. Review host and candidate state; demo remains untouched.\n")

if __name__=="__main__":
    main()
