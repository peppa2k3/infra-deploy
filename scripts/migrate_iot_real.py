#!/usr/bin/env python3
"""Root-only, one-app private preparation and public cutover. Never invoked over SSH CI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import sys
import time
from urllib.request import Request,ProxyHandler,build_opener

sys.dont_write_bytecode=True
SRC=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SRC))
from scripts import preflight_control_iot_real as pre, prepare_iot_real as prepare, iot_reserved_broker as guard
from scripts import bootstrap_control as b, bootstrap_pilot as h, upgrade_control_iot as init
from scripts.upgrade_control_router import exact_file,installed_file,operation_lock,sha,FILES,NEW_BROKER,BROKER
from control_v2 import model,iot_real_candidate as real,iot_phase_capacity as phases
from control_v2.iot_cutover_transaction import PHASES,converge,recover
from control_v2.iot_real_release import APPROVED_RELEASE, LEGACY_RELEASE, REVIEWED_RELEASES
from infra_deploy.engine import Docker,atomic_write,NoRedirect
from infra_deploy.protocol import decode,permitted_release,target,Rejected

ROOT=Path(real.BASE)
STATE=ROOT/"cutover-state.json"
PUBLIC=ROOT/"public-compose.json"
DEMO_CONFIG=b.ROOT/"apps"/real.APP
DEMO_STATE=b.STATE/"releases"/real.APP
BACK_CONFIG=ROOT/"demo-config-archive"
BACK_STATE=b.STATE/"iot-real-demo-release-archive"
POLICY=b.ROOT/"policy.json"
PROFILE="personal-profile"
DEMO_PROJECT=target(real.APP,"staging")
OWNER_CHECK=prepare.OWNER_CHECK
LEGACY_GUARDED_BROKER_SHA="65fb9adafd7d233b3afbd51038028d5f10811c9a06bb3ce8be2f2beee2d6ab10"
GUARDED_BROKER_SHA="d0c606bbfd39c529008b7fcd23e533d5bfeb05a75d75d8338f16917cc6ad41b0"


def guarded_sha(release):
    h.need(release in REVIEWED_RELEASES,"Unknown reviewed release guard")
    return LEGACY_GUARDED_BROKER_SHA if release==LEGACY_RELEASE else GUARDED_BROKER_SHA


def broker_bytes(active,release=APPROVED_RELEASE):
    old=(SRC/"control_v2/broker.py").read_bytes()
    h.need(sha(old)==NEW_BROKER,"Canonical original broker differs")
    new=guard.guarded_bytes(old,release)
    h.need(sha(new)==guarded_sha(release),"Reviewed guarded broker source differs")
    return new if active else old


def set_broker(active,release=APPROVED_RELEASE):
    """Only exact original or exact guarded bytes. Atomic mode-preserving replacement."""
    expected=broker_bytes(active,release)
    current=exact_file(BROKER,0o644)
    h.need(sha(current) in (NEW_BROKER,guarded_sha(release)),"Unknown broker source; refuse replacement")
    if current!=expected:
        fd,name=tempfile.mkstemp(prefix=".broker-iot-reserve-",dir=BROKER.parent)
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(expected);stream.flush();os.fchmod(stream.fileno(),0o644);os.fsync(stream.fileno())
            os.replace(name,BROKER)
            directory=os.open(BROKER.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(directory)
            finally:os.close(directory)
        finally:
            if os.path.exists(name):os.unlink(name)
    h.need(exact_file(BROKER,0o644)==expected,"Broker replacement verification failed")


def require_guard(release):
    h.need(exact_file(BROKER,0o644)==broker_bytes(True,release),"IoT future profile peak guard not installed")


def expected_files(app):
    config=b.ROOT/"apps"/app; state=b.STATE/"releases"/app
    return (config/"binding.json",*(config/"staging"/n for n in ("compose.yml","manifest.json","runtime.env","runtime.sha256")),
            *(state/"staging"/n for n in ("state.json","release.env")))

def fixed_snapshot(app,policy):
    config=b.ROOT/"apps"/app; state=b.STATE/"releases"/app
    for d in (config,config/"staging",state,state/"staging"):
        h.need(h.check_dir(d,private=True),"Managed metadata directory changed")
    alias=policy["aliases"][app]
    binding=model.binding(policy,app,alias["repo"],alias["template"])
    compose,spec=model.render(policy,binding)
    for path,obj in ((config/"binding.json",binding),(config/"staging/compose.yml",compose),(config/"staging/manifest.json",spec)):
        h.need(exact_file(path,0o600)==model.data(obj),"Managed template drift")
    runtime=exact_file(config/"staging/runtime.env",0o600,4096)
    h.need(exact_file(config/"staging/runtime.sha256",0o600,128)==(sha(runtime)+"\n").encode(),"Managed runtime drift")
    journal=decode(exact_file(state/"staging/state.json",0o600))
    h.need(type(journal) is dict and set(journal)=={"current","previous","pending"} and journal["current"] is not None and journal["pending"] is None,
           "Managed release pending or invalid")
    for r in (journal["current"],journal["previous"]):
        if r is not None: permitted_release(r,spec)
    expected="".join(f'{spec["images"][k]["variable"]}={v}\n' for k,v in sorted(journal["current"]["images"].items())).encode()
    h.need(exact_file(state/"staging/release.env",0o600)==expected,"Managed release env drift")
    if app==real.APP: h.need(journal["current"]==pre.DEMO_RELEASE and runtime==b"","Unexpected demo release")
    return {str(path):sha(exact_file(path,0o600)) for path in expected_files(app)},journal["current"]

def narrow(p):
    init.policy_pair(model.data(p))
    return model.policy({**p,"aliases":{PROFILE:p["aliases"][PROFILE]},"max_apps":1,
                         "memory_mib":model.TYPES["profile-pg-v1"][0],"cpu_millis":model.TYPES["profile-pg-v1"][1]})

def marker_for(policy,old_marker):
    out=dict(old_marker);out["policy_sha256"]=sha(model.data(policy));return out

def validates_installed(s):
    h.need(b.check_user(),"Control account differs")
    keyline=exact_file(b.HOME/".ssh/authorized_keys",0o644,4096)
    sudo=exact_file(b.SUDO,0o440)
    h.need(sha(keyline)==s["key_sha"] and sha(sudo)==s["sudo_sha"],"Control key or sudo rule drift")
    h.need(b.sole_sudo_rule(h.run(["/usr/bin/sudo","-l","-U",b.USER])),"Unexpected effective sudo grants")
    h.run(["/usr/sbin/visudo","-c"])
    for rel,mode,digest in FILES:
        want=NEW_BROKER if rel=="control_v2/broker.py" else digest
        allowed=(NEW_BROKER,guarded_sha(s["release"])) if rel=="control_v2/broker.py" else (want,)
        h.need(sha(exact_file(installed_file(rel),mode)) in allowed and sha((SRC/rel).read_bytes())==want,"Installed broker drift")
    broker_bytes(True,s["release"])

def validate_journal(s):
    h.need(type(s) is dict and set(s)=={"version","phase","release","old_policy","old_marker","demo_sha","profile_sha","key_sha","sudo_sha"},
           "Unexpected cutover journal")
    h.need(s["version"]==1 and s["phase"] in PHASES,"Unexpected migration phase")
    p=s["old_policy"];_,old,is_new=init.policy_pair(model.data(p))
    h.need(is_new and p==old and p["max_apps"]==2 and p["memory_mib"]==1536 and p["cpu_millis"]==2000,"Unexpected reviewed demo policy")
    h.need(s["release"] in REVIEWED_RELEASES,"Journal release differs from pinned reviewed candidate")
    real.compose_plan(p,s["release"])
    marker=s["old_marker"]
    h.need(type(marker) is dict and set(marker)=={"v","account","policy_sha256","public_key_sha256"} and marker.get("v")==2 and marker.get("account")==b.USER
           and marker["policy_sha256"]==sha(model.data(p)),"Old marker differs")
    for app,key in ((real.APP,"demo_sha"),(PROFILE,"profile_sha")):
        h.need(set(s[key])=={str(x) for x in expected_files(app)} and
               all(type(v) is str and len(v)==64 and all(c in "0123456789abcdef" for c in v) for v in s[key].values()),"Snapshot paths or hashes differ")
    h.need(exact_file(POLICY,0o600) in (model.data(p),model.data(narrow(p))),"Unknown installed policy; operator review required")
    h.need(exact_file(b.MARK,0o600) in (model.data(marker),model.data(marker_for(narrow(p),marker))),"Unknown installation marker")
    validates_installed(s)
    candidate,_=prepare.checked_candidate(p,ROOT,require_provisioned=False)
    h.need(candidate["release"]==s["release"],"Candidate release differs from journal")
    return s

def save(s):atomic_write(STATE,model.data(s))

def container(docker,cid):
    x=decode(docker.run(["inspect","--type","container",cid],30).encode())
    h.need(type(x)is list and len(x)==1,"Invalid container inspection")
    return x[0]

def project_ids(docker,project):
    return docker.run(["ps","-aq","--filter","label=com.docker.compose.project="+project],30).splitlines()

def route_probe(domain,path,marker,real_health=False,wait=150):
    opener=build_opener(ProxyHandler({}),NoRedirect())
    until=time.monotonic()+wait
    while time.monotonic()<until:
        try:
            req=Request("https://"+domain+path+"?infra_check="+secrets.token_hex(8),headers={"Cache-Control":"no-cache"})
            with opener.open(req,timeout=min(5,max(.1,until-time.monotonic()))) as response:
                if 200<=response.status<300 and response.headers.get("X-Infra-Staging-Revision")==marker:
                    if real_health:
                        health=json.loads(response.read(4096));h.need(health=={"mongo":True,"mqtt":True},"Wrong real app health")
                    return
        except (OSError,ValueError,h.Refused):pass
        time.sleep(2)
    raise Rejected("HTTPS expected release marker/readiness not reached")

def ref_marker(ref):return hashlib.sha256(ref.encode()).hexdigest()[:24]

def checked_location(original,backup):
    h.need(not original.is_symlink() and not backup.is_symlink(),"Unsafe archive path")
    h.need(original.is_dir()!=backup.is_dir(),"Expected exactly one demo metadata location")
    actual=original if original.is_dir() else backup
    h.check_parents(actual);h.need(h.check_dir(actual,private=True),"Unsafe demo metadata")
    return actual

def demo_locations(s):
    c=checked_location(DEMO_CONFIG,BACK_CONFIG);r=checked_location(DEMO_STATE,BACK_STATE)
    for name,want in s["demo_sha"].items():
        original=Path(name)
        if original.is_relative_to(DEMO_CONFIG): file=c/original.relative_to(DEMO_CONFIG)
        else: file=r/original.relative_to(DEMO_STATE)
        h.need(sha(exact_file(file,0o600))==want,"Demo archive metadata drift")
    return c,r

def swap_dir(src,dst):
    h.need(not dst.exists() and not dst.is_symlink() and src.is_dir() and not src.is_symlink(),"Unexpected metadata move")
    h.need(src.parent.stat().st_dev==dst.parent.stat().st_dev,"Archive must be on same filesystem")
    os.rename(src,dst)
    for d in (src.parent,dst.parent):
        fd=os.open(d,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)

class Ops:
    def __init__(self,docker,*,retry=False):self.d=docker;self.retry=retry
    def narrow_policy(self,s):
        validate_journal(s);p=narrow(s["old_policy"])
        h.need(exact_file(POLICY,0o600)==model.data(s["old_policy"]),"Policy changed before cutover")
        h.need(exact_file(b.MARK,0o600)==model.data(s["old_marker"]),"Marker changed before cutover")
        # Install the exact restrictive admission hotfix BEFORE policy change,
        # demo stop, or candidate startup. Drain any process that imported the
        # original broker while it was waiting for stdin; no killing processes.
        set_broker(True,s["release"])
        guard.verify_no_serve_processes()
        require_guard(s["release"])
        atomic_write(POLICY,model.data(p));atomic_write(b.MARK,model.data(marker_for(p,s["old_marker"])))
    def archive_demo_files(self,s):
        c,r=demo_locations(s)
        if c==DEMO_CONFIG:swap_dir(c,BACK_CONFIG)
        if r==DEMO_STATE:swap_dir(r,BACK_STATE)
        demo_locations(s)
    def demo_ids(self,s,allow_missing=False):
        ids=project_ids(self.d,DEMO_PROJECT)
        h.need(len(ids)==1 or (allow_missing and not ids),"Unexpected demo container count")
        for cid in ids:
            obj=container(self.d,cid);labels=obj["Config"]["Labels"]
            h.need(labels.get("com.docker.compose.project")==DEMO_PROJECT and labels.get("com.docker.compose.service")=="web"
                   and obj["Config"]["Image"]==pre.DEMO_RELEASE["images"]["web"],"Demo container identity differs")
        return ids
    def demo_command(self,s,args):
        c,r=demo_locations(s);cfg=c/"staging";state=r/"staging"
        self.d.env["INFRA_ROUTE_MARK"]=ref_marker(pre.DEMO_RELEASE["images"]["web"])
        self.d.run(["compose","--project-name",DEMO_PROJECT,"--project-directory",str(cfg),"--file",str(cfg/"compose.yml"),
                   "--env-file",str(cfg/"runtime.env"),"--env-file",str(state/"release.env"),*args],360)
    def stop_demo(self,s):
        self.demo_ids(s)
        self.demo_command(s,["stop","web"])
        h.need(not any(container(self.d,x)["State"]["Running"] for x in self.demo_ids(s)),"Demo did not stop")
    def prepare_private(self,s):
        require_guard(s["release"])
        demo_locations(s)
        snap,_=fixed_snapshot(PROFILE,narrow(s["old_policy"]))
        h.need(snap==s["profile_sha"],"Profile changed before private startup")
        phases.validate_live_projects(s["old_policy"],self.d,demo_running=False)
        phases.measure_host_capacity(s["old_policy"],self.d,"after_stop")
        if self.retry:
            prepare.start_staged_locked(s["old_policy"],s["release"],self.d,ROOT,retry=True)
        else:
            prepare.start_staged_locked(s["old_policy"],s["release"],self.d,ROOT)
    def public_cmd(self,s):
        expected=model.data(real.compose_plan(s["old_policy"],s["release"],public=True)[0])
        h.need(exact_file(PUBLIC,0o600)==expected,"Public Compose drift")
        return prepare.compose_cmd(ROOT)[:-1]+[str(PUBLIC)]
    def start_public(self,s):
        require_guard(s["release"])
        prepare.check_private_runtime(s["old_policy"],s["release"],self.d)
        expected=model.data(real.compose_plan(s["old_policy"],s["release"],public=True)[0])
        if PUBLIC.exists() or PUBLIC.is_symlink():
            h.need(self.retry and exact_file(PUBLIC,0o600)==expected,"Unexpected or drifted public plan")
        else:
            atomic_write(PUBLIC,expected)
        print("PUBLIC START: waiting for exact app, Mongo and MQTT health (up to 300s).",flush=True)
        self.d.run(self.public_cmd(s)+["up","-d","--wait","--wait-timeout","300","--no-build","--pull","never"],360)
        print("PUBLIC HEALTH PASS: validating owner, HTTPS marker and MQTT TLS.",flush=True)
    def verify_public(self,s):
        require_guard(s["release"])
        pre.verify_provisioning(ROOT)
        expected=real.compose_plan(s["old_policy"],s["release"],public=True)[0]["services"]
        seen=set()
        for cid in project_ids(self.d,real.PROJECT):
            obj=container(self.d,cid);labels=obj["Config"]["Labels"];name=labels.get("com.docker.compose.service")
            h.need(name in expected and name not in seen and labels.get("com.docker.compose.project")==real.PROJECT and
                   obj["Config"]["Image"]==expected[name]["image"] and obj["State"]["Running"] and obj["State"]["Health"]["Status"]=="healthy",
                   "Real candidate container unhealthy or mismatched")
            seen.add(name)
            for k,v in expected[name]["labels"].items():h.need(labels.get(k)==v,"Real router label drift")
            host=obj["HostConfig"]; cap_mem,cap_cpu=real.CAPS[name]
            h.need(host.get("Memory")==cap_mem*1024*1024 and host.get("NanoCpus")==cap_cpu*1000000 and
                   host.get("PidsLimit")==expected[name]["pids_limit"] and host.get("Privileged") is False,
                   "Real resource/capability limits differ")
            if name in ("app","mosquitto"):
                h.need(host.get("ReadonlyRootfs") is True and "ALL" in (host.get("CapDrop") or []),"Real service lost read-only/no-capability guard")
            net={real.PROJECT+"_app"}
            if name=="app":net.add(s["old_policy"]["proxy"]["network"])
            if name=="mosquitto":net.add(real.PROJECT+"_device_ingress")
            h.need(set(obj["NetworkSettings"]["Networks"])==net,"Real service network drift")
            h.need(not any(k.startswith("traefik.http.") or k.startswith("traefik.tcp.") for k in labels if k not in expected[name]["labels"]),
                   "Unexpected router label")
            bindings={k:v for k,v in (host.get("PortBindings") or {}).items() if v}
            if name=="mosquitto":h.need(set(bindings)=={"8883/tcp"} and all(x["HostPort"]=="8883" for x in bindings["8883/tcp"]),"Unexpected MQTT publish port")
            else:h.need(not bindings,"Unexpected public service port")
        h.need(seen==set(expected),"Missing real services")
        self.d.run(self.public_cmd(s)+["exec","-T","app","node","-e",OWNER_CHECK],60)
        route_probe(real.DOMAIN,"/health",ref_marker(s["release"]["images"]["app"]),True)
        # TLS endpoint's local host publishing must present the provisioned CA,
        # verify the actual public DNS name as SNI/SAN. External CI/owner checks
        # separately confirm provider firewall reachability.
        ctx=ssl.create_default_context(cafile=str(ROOT/"mqtt/certs/ca.crt"));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        with socket.create_connection(("127.0.0.1",8883),timeout=8) as sock:
            with ctx.wrap_socket(sock,server_hostname=real.DOMAIN):pass
    def verify_commit(self,s):
        require_guard(s["release"])
        c,r=demo_locations(s);h.need(c==BACK_CONFIG and r==BACK_STATE,"Demo archive incomplete")
        h.need(exact_file(POLICY,0o600)==model.data(narrow(s["old_policy"])) and exact_file(b.MARK,0o600)==model.data(marker_for(narrow(s["old_policy"]),s["old_marker"])),"Reserved quota policy drift")
        h.need(not any(container(self.d,x)["State"]["Running"] for x in self.demo_ids(s)),"Demo route still active")
        snap,rel=fixed_snapshot(PROFILE,narrow(s["old_policy"]))
        h.need(snap==s["profile_sha"],"Profile changed during migration")
        route_probe(s["old_policy"]["aliases"][PROFILE]["domain"],"/health",ref_marker(rel["images"]["web"]))
    def report_failure(self,s,original):
        # No exception text or Docker log payload. Persist a bounded phase and
        # error category; emit only projected candidate status.
        category=type(original).__name__
        if category not in ("Refused","Rejected","OSError","ValueError","KeyError","TypeError","RuntimeError","TimeoutError","KeyboardInterrupt","SSLError","ConnectionRefusedError"):
            category="Other"
        path=ROOT/"last-failure.json"
        if path.exists() or path.is_symlink(): exact_file(path,0o600,4096)
        atomic_write(path,model.data({"version":1,"phase":s["phase"],"category":category}))
        print(f"FAILURE PHASE: {s['phase']}; category={category}",flush=True)
        prepare.print_candidate_status(self.d)
    def withdraw_candidate(self,s):
        validate_journal(s)
        # Exact project/service/image matching before stop, no deleted data.
        prepare.guarded_stop(s["old_policy"],self.d,ROOT)
        if PUBLIC.exists() or PUBLIC.is_symlink():
            # Stopped public-labelled containers would still collide with the
            # conservative old broker's all-container route guard. Recreate
            # only the exact candidate services in the private configuration,
            # WITHOUT starting them or removing any volume/image.
            self.public_cmd(s) # refuse a drifted public file
            self.d.run(prepare.compose_cmd(ROOT)+["up","--no-start","--no-build","--pull","never","app","mosquitto"],360)
        expected=real.compose_plan(s["old_policy"],s["release"])[0]["services"]
        for cid in project_ids(self.d,real.PROJECT):
            obj=container(self.d,cid);labels=obj["Config"]["Labels"];name=labels.get("com.docker.compose.service")
            h.need(name in expected and obj["Config"]["Image"]==expected[name]["image"] and not obj["State"]["Running"]
                   and labels.get("traefik.enable")=="false"
                   and not any(k.startswith("traefik.http.") or k.startswith("traefik.tcp.") for k in labels)
                   and not any((obj["HostConfig"].get("PortBindings") or {}).values()),
                   "Candidate still has a running or public-labelled service after withdrawal")
    def restore_demo_files(self,s):
        c,r=demo_locations(s)
        if c==BACK_CONFIG:swap_dir(c,DEMO_CONFIG)
        if r==BACK_STATE:swap_dir(r,DEMO_STATE)
        demo_locations(s)
    def start_demo(self,s):
        self.demo_ids(s,allow_missing=True)
        self.demo_command(s,["up","-d","--no-build","--pull","never","--wait","--wait-timeout","120","web"])
        self.demo_ids(s)
    def verify_demo(self,s):
        route_probe(real.DOMAIN,"/",ref_marker(pre.DEMO_RELEASE["images"]["web"]))
    def restore_policy(self,s):
        old=s["old_policy"]
        h.need(exact_file(POLICY,0o600) in (model.data(old),model.data(narrow(old))),"Cannot restore unknown policy")
        atomic_write(POLICY,model.data(old));atomic_write(b.MARK,model.data(s["old_marker"]))
    def verify_rollback(self,s):
        c,r=demo_locations(s);h.need(c==DEMO_CONFIG and r==DEMO_STATE,"Demo metadata not restored")
        validate_journal(s)
        h.need(not any(container(self.d,x)["State"]["Running"] for x in project_ids(self.d,real.PROJECT)),"Real candidate still running")
        snap,rel=fixed_snapshot(PROFILE,s["old_policy"])
        h.need(snap==self.profile_before_rollback,"Profile changed during rollback")
        from control_v2.broker import Broker
        old_broker=Broker(root=b.ROOT,state=b.STATE,docker=self.d)
        old_broker.check_routes(old_broker.enrolled(real.APP),True)
        route_probe(s["old_policy"]["aliases"][PROFILE]["domain"],"/health",ref_marker(rel["images"]["web"]))
        # Restore the original broker only AFTER the old policy and exact
        # demo route are healthy, and real candidate services stopped/withdrawn.
        set_broker(False,s["release"])
    def set_profile_snapshot(self,s):
        p=decode(exact_file(POLICY,0o600))
        h.need(p in (s["old_policy"],narrow(s["old_policy"])),"Unknown profile reservation")
        self.profile_before_rollback=fixed_snapshot(PROFILE,p)[0]

def begin(policy,release,docker):
    h.need(not STATE.exists() and not STATE.is_symlink() and not PUBLIC.exists() and not PUBLIC.is_symlink(),"Existing migration journal; explicit review/rollback required")
    for a,b_ in ((DEMO_CONFIG,BACK_CONFIG),(DEMO_STATE,BACK_STATE)):
        h.need(not b_.exists() and not b_.is_symlink() and a.parent.stat().st_dev==b_.parent.stat().st_dev,"Unsafe archive location")
    d,_=fixed_snapshot(real.APP,policy);p,_=fixed_snapshot(PROFILE,policy)
    state={"version":1,"phase":"planned","release":release,"old_policy":policy,"old_marker":decode(exact_file(b.MARK,0o600)),
           "demo_sha":d,"profile_sha":p,"key_sha":sha(exact_file(b.HOME/".ssh/authorized_keys",0o644,4096)),
           "sudo_sha":sha(exact_file(b.SUDO,0o440))}
    validate_journal(state)
    ops=Ops(docker);ops.demo_ids(state);ops.verify_demo(state);ops.profile_before_rollback=p
    _,profile_release=fixed_snapshot(PROFILE,policy)
    route_probe(policy["aliases"][PROFILE]["domain"],"/health",ref_marker(profile_release["images"]["web"]))
    phases.validate_live_projects(policy,docker)
    # Image pulls can change RAM/disk headroom. Check again BEFORE journalling
    # the maintenance window; after demo stop, check again before any startup.
    phases.measure_host_capacity(policy,docker,"before_stop")
    save(state);return converge(state,ops,save)

def retry_preview(s,docker):
    """Re-admit the exact release only after demonstrably complete rollback."""
    h.need(s["phase"]=="rolled_back","Retry requires completed rollback; use --rollback first")
    p=s["old_policy"]
    h.need(exact_file(POLICY,0o600)==model.data(p)
           and exact_file(b.MARK,0o600)==model.data(s["old_marker"])
           and exact_file(BROKER,0o644)==broker_bytes(False,s["release"]),"Original broker or policy not restored")
    c,r=demo_locations(s)
    h.need(c==DEMO_CONFIG and r==DEMO_STATE,"Demo metadata not fully restored")
    snap,profile_release=fixed_snapshot(PROFILE,p)
    h.need(snap==s["profile_sha"],"Profile changed since the reviewed migration; operator review required")
    if PUBLIC.exists() or PUBLIC.is_symlink():
        h.need(exact_file(PUBLIC,0o600)==model.data(real.compose_plan(p,s["release"],public=True)[0]),"Retained public plan drift")
    # Reuse provisioning and closed-world namespace checks, never relax
    # memory/CPU/disk, exact template, route, ingress or secret constraints.
    h.need(pre.preflight_locked(maintenance=True,retry_release=s["release"])==p,"Retry policy differs")
    prepare.verify_image(docker,s["release"])
    for ref in (real.MONGO,real.MQTT):
        h.need(bool(docker.run(["image","inspect","--format","{{.Id}}",ref],30).strip()),"Pinned dependency image missing")
    ops=Ops(docker,retry=True)
    ops.demo_ids(s);ops.verify_demo(s)
    route_probe(p["aliases"][PROFILE]["domain"],"/health",ref_marker(profile_release["images"]["web"]))
    ops.profile_before_rollback=snap
    return ops


def archive_rolled_back(s):
    """Preserve a durable, root-owned audit copy before rearming the journal."""
    raw=exact_file(STATE,0o600)
    h.need(s["phase"]=="rolled_back" and raw==model.data(s),"Rollback journal changed before retry")
    path=ROOT/("cutover-rolled-back-"+secrets.token_hex(16)+".json")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    directory=os.open(ROOT,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(directory)
    finally:os.close(directory)
    h.need(exact_file(path,0o600)==raw,"Rollback audit archive verification failed")


def apply_retry(s,ops):
    # Re-arm in place only after the validated preview under the same lock.
    # If interrupted once planned is durable, normal --rollback restores the
    # demo again. All root credentials, plans, images and volumes stay intact.
    archive_rolled_back(s)
    state={**s,"phase":"planned"}
    save(state)
    return converge(state,ops,save)

def require_settled_dns_transition():
    """Do not consume a mixed release/Compose journal after interrupted upgrade."""
    path=ROOT/"dns-candidate-transition.json"
    if not (path.exists() or path.is_symlink()): return
    t=decode(exact_file(path,0o600))
    h.need(type(t) is dict and set(t)=={"version","phase","old_state","public_present","hashes","provision_sha","storage"}
           and t["version"]==1 and t["phase"] in ("completed","restored"),
           "DNS candidate transition not settled; rerun its admin recovery command")
    s=decode(exact_file(STATE,0o600))
    expected=APPROVED_RELEASE if t["phase"]=="completed" else LEGACY_RELEASE
    h.need(type(s) is dict and s.get("release")==expected and t["old_state"].get("release")==LEGACY_RELEASE,
           "DNS candidate transition release and cutover journal differ")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--release");p.add_argument("--image");p.add_argument("--apply",action="store_true");p.add_argument("--rollback",action="store_true")
    p.add_argument("--retry",action="store_true",help="Retry the exact recorded release only after verified complete rollback")
    p.add_argument("--approve-public-mqtt",action="store_true",help="Administrator explicitly approved fixed TCP 8883 exposure/provider firewall review")
    p.add_argument("--approve-demo-downtime",action="store_true",help="Administrator explicitly approved a temporary outage of ONLY the IoT demo")
    args=p.parse_args()
    try:
        h.need(os.geteuid()==0,"Root administrator required")
        h.need((b.STATE/"lock").is_file(),"Existing control lock required")
        os.umask(0o077)
        with operation_lock(False):
            require_settled_dns_transition()
            docker=Docker(config_dir=str(b.ROOT/"registry"))
            if args.rollback:
                h.need(not args.retry,"Rollback and retry are mutually exclusive")
                h.need(not args.release and not args.image and not args.approve_public_mqtt and not args.approve_demo_downtime,"Rollback uses exact journal, not incoming release")
                if not STATE.exists():
                    policy=decode(exact_file(POLICY,0o600))
                    h.need((ROOT/prepare.STATE).exists(),"No migration or private candidate journal")
                    prepare.checked_candidate(policy,ROOT,require_provisioned=False)
                    if args.apply:prepare.guarded_stop(policy,docker,ROOT)
                    print("PRIVATE CANDIDATE STOPPED" if args.apply else "PLAN: stop private candidate only; preserve volumes")
                    return
                state=validate_journal(decode(exact_file(STATE,0o600)))
                if not args.apply:
                    print("PLAN: stop only exact real IoT services and restore recorded demo; preserve all data.");return
                ops=Ops(docker);ops.set_profile_snapshot(state);recover(state,ops,save)
                print("ROLLBACK PASS: exact demo restored; real volumes retained.");return
            # Existing rollback and completed deployments retain their own
            # exact release guard and plans until the dedicated admin transition.
            existing=STATE.exists() or STATE.is_symlink()
            state=validate_journal(decode(exact_file(STATE,0o600))) if existing else None
            release=state["release"] if existing else APPROVED_RELEASE
            h.need(not args.release or args.release==release["release"],"Source differs from pinned reviewed release")
            h.need(not args.image or args.image==release["images"]["app"],"Image differs from pinned reviewed digest")
            if existing:
                if args.retry:
                    ops=retry_preview(state,docker)
                    if not args.apply:
                        print("RETRY DRY RUN PASS: exact rollback, stopped candidate and capacity verified; credentials and volumes retained.")
                        return
                    h.need(args.approve_public_mqtt and args.approve_demo_downtime,"Retry requires explicit --approve-public-mqtt and --approve-demo-downtime")
                    apply_retry(state,ops)
                    print("CUTOVER PASS: real IoT healthy after retry; previous demo preserved for rollback; profile unchanged.")
                    return
                h.need(state["phase"]=="completed","Incomplete or rolled-back migration; run explicit rollback, then --retry dry run")
                Ops(docker).verify_public(state);print("ALREADY HEALTHY: exact real IoT release.");return
            h.need(not args.retry,"Retry requires an existing completed rollback journal")
            policy=pre.preflight_locked(require_provisioned=False,maintenance=True)
            real.compose_plan(policy,release)
            if not args.apply:
                print("DRY RUN PASS: maintenance capacity, exact profile and demo verified; demo-only outage required. No public route or credential changes.");return
            h.need(args.approve_public_mqtt,"Explicit --approve-public-mqtt required after ingress/firewall review")
            h.need(args.approve_demo_downtime,"Explicit --approve-demo-downtime required for the maintenance window")
            if not (ROOT/"runtime.env").exists():
                helper=SRC/"scripts/provision_real_iot.py"
                h.need(sha(helper.read_bytes())==PROVISION_HELPER_SHA256,"Provisioning helper source drift")
                subprocess.run(["/usr/bin/python3","-I","-B",str(helper),"init","--apply"],check=True)
            pre.verify_provisioning(ROOT)
            prepare.stage_locked(policy,release,docker,ROOT)
            begin(policy,release,docker)
            print("CUTOVER PASS: real IoT healthy; previous demo preserved for rollback; profile unchanged.")
    except (h.Refused,Rejected,OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError) as exc:
        # No Docker stderr/config or secret payloads.
        p.exit(1,"Migration refused or failed: "+ (str(exc) if isinstance(exc,(h.Refused,Rejected,RuntimeError)) else "invalid host state; review private journal") +"\n")

PROVISION_HELPER_SHA256="e6d0a39d2c7dca6b13f7d4341c9a42515cc7c1a121a94b081adf473f2ce3bdad"
if __name__=="__main__":main()
