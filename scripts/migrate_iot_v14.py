#!/usr/bin/env python3
"""One-time root-only IoT v1.4 migration; default preview, explicit apply/recover."""
import argparse,hashlib,json,os,re,secrets,shutil,stat,sys,tempfile,time
from urllib.request import Request,ProxyHandler,build_opener
from pathlib import Path
sys.dont_write_bytecode=True
SRC=Path(__file__).resolve().parents[1];sys.path.insert(0,str(SRC))
from scripts import migrate_iot_real as m, prepare_iot_real as prep, bootstrap_control as b, bootstrap_pilot as h, preflight_control_iot_real as pre, iot_reserved_broker as old_guard
from scripts.upgrade_control_router import exact_file,operation_lock,sha,BROKER
from control_v2 import model,iot_real_candidate as old,iot_v14_candidate as v,iot_v14_dynsec as dyn,iot_v14_guard as guard,iot_phase_capacity as capacity
from control_v2.iot_v14_transaction import PHASES,POST_COMMIT,converge,recover,forward
from infra_deploy.engine import Docker,atomic_write
from infra_deploy.protocol import decode,Rejected
ROOT=m.ROOT
STATE=ROOT/"v14-state.json"
PRIVATE=ROOT/"v14-private.json"
PUBLIC=ROOT/"v14-public.json"
ENV=ROOT/"v14.env"
CONF=ROOT/"v14-mqtt-config"
FAILURE=ROOT/"v14-last-failure.json"
CATEGORIES={"Refused","Rejected","OSError","ValueError","KeyError","TypeError","RuntimeError","TimeoutError","KeyboardInterrupt","SSLError","ConnectionRefusedError","HTTPError","URLError","Other"}
CONFIG=SRC/"control_v2/iot-v14-mosquitto.conf"
OWNER="""const {MongoClient}=require('mongodb');(async()=>{const c=new MongoClient('mongodb://'+encodeURIComponent(process.env.MONGO_USER)+':'+encodeURIComponent(process.env.MONGO_PASSWORD)+'@'+process.env.MONGO_HOST+':27017/iot?authSource=iot');try{await c.connect();let n=await c.db('iot').collection('users').countDocuments({username:process.env.ADMIN_USER,active:true,role:'admin'});let r=await fetch('http://127.0.0.1:8080/api/auth/me');let q=await fetch('http://127.0.0.1:8080/health');let x=await q.json();if(n!==1||r.status!==401||!q.ok||x.mongo!==true||x.mqtt!==true||x.credentials!==true)process.exitCode=1}finally{await c.close()}})().catch(()=>{process.exitCode=1});"""
def exists(p):return p.exists() or p.is_symlink()
def save(s):atomic_write(STATE,model.data(s))
def snapshot():
    raw=exact_file(m.STATE,0o600);s=decode(raw)
    h.need(s["phase"]=="completed" and s["release"]==v.V13,"Expected settled exact v1.3")
    return s,sha(raw)
def inspect(d):
    out={}
    for cid in m.project_ids(d,v.PROJECT):
        x=m.container(d,cid);name=x["Config"]["Labels"]["com.docker.compose.service"]
        h.need(name in v.CAPS and name not in out and x["Name"]=="/"+v.PROJECT+"-"+name+"-1","Unexpected IoT project resource")
        out[name]=x
    return out
def mounts(x):
    return sorted([{"type":a["Type"],"name":a.get("Name",""),"source":a["Source"],"target":a["Destination"],"rw":a["RW"]} for a in x["Mounts"]],key=lambda a:a["target"])
def disk_path(d):
    name=v.PROJECT+"_mqtt"
    x=decode(d.run(["volume","inspect",name],30).encode())[0]
    h.need(x["Name"]==name and x["Driver"]=="local" and x.get("Options") in ({},None) and x["Labels"].get("com.docker.compose.project")==v.PROJECT
           and x["Labels"].get("com.docker.compose.volume")=="mqtt","Unexpected MQTT volume")
    path=Path(x["Mountpoint"]);h.need(path.is_absolute() and path.name=="_data" and path.parent.name==name,"Unexpected volume path")
    return path
def plan(s,public):return model.data(v.compose_plan(s["old_policy"],v.RELEASE,public=public))
def capacity_requirements(policy,phase):
    h.need(phase in ("old_running","new_start"),"Unknown capacity phase")
    # Current old services' hard caps are verified by the existing v1.3
    # verifier. Before stopping them admit only current phase; before
    # starting any new service independently demand the full v1.4 cap.
    caps=old.MEM if phase=="old_running" else v.MEM
    return 832+caps+policy["reserve_mib"],1050+v.CPU,policy["min_free_mib"]+2048

def memory_read():
    mem={}
    for line in Path("/proc/meminfo").read_text().splitlines():
        n,_,r=line.partition(":")
        if n in ("MemAvailable","MemTotal","SwapTotal"):mem[n]=int(r.split()[0])//1024
    return mem

def resident_anon_mib(container, mem, nano, proc_root=Path("/proc"), cg_root=Path("/sys/fs/cgroup")):
    """Credit only resident anonymous memory already charged to a verified, running cgroup.
    Do not credit file cache, swap, unrelated containers, or unverifiable paths.
    """
    try:
        if container["State.Running"] is not True or container["State.Restarting"] or container["State.OOMKilled"]:
            return 0
        capacity.cgroup_limits(container,mem*1048576,nano,proc_root,cg_root)
        cid=container["Id"];pid=container["State.Pid"]
        members={}
        for line in (proc_root/str(pid)/"cgroup").read_text().splitlines():
            _,controllers,name=line.split(":",2)
            for c in controllers.split(","):members[c]=name
        v2="" in members and (cg_root/"cgroup.controllers").exists()
        base=(cg_root if v2 else cg_root/"memory").resolve()
        name=members["" if v2 else "memory"]
        parts=Path(name).parts
        if cid not in parts and "docker-"+cid+".scope" not in parts:return 0
        target=(base/name.lstrip("/")).resolve()
        if not target.is_relative_to(base):return 0
        field="anon" if v2 else "total_rss"
        values=[line.split()[1] for line in (target/"memory.stat").read_text().splitlines()
                if line.split() and line.split()[0]==field and len(line.split())==2]
        if len(values)!=1 or not values[0].isdigit():return 0
        # A second membership read prevents crediting a replaced PID/cgroup.
        if not any(line.split(":",2)[-1]==name for line in (proc_root/str(pid)/"cgroup").read_text().splitlines()):return 0
        return min(mem,int(values[0])//1048576)
    except (OSError,ValueError,KeyError,TypeError,IndexError,Rejected):
        return 0

def admission_credit(s,d,profile_ids):
    # Only unchanged healthy Mongo and profile web/db are already resident.
    # The old broker/app receive no credit: the next phase replaces them.
    profile=capacity.inspect_project(d,capacity.target(m.PROFILE,"staging"))
    iot=capacity.inspect_project(d,v.PROJECT)
    components=[]
    for name,mem in (("web",512),("db",320)):
        c=profile.get(name,{})
        if c.get("Id")==profile_ids.get(name) and c.get("HostConfig.Memory")==mem*1048576:
            components.append((c,mem,c["HostConfig.NanoCpus"]))
    c=iot.get("mongo",{})
    mongo=v.compose_plan(s["old_policy"],v.RELEASE)["services"]["mongo"]
    if c.get("Config.Image")==mongo["image"] and c.get("HostConfig.Memory")==512*1048576 and c.get("HostConfig.NanoCpus")==150000000:
        components.append((c,512,150000000))
    return sum(resident_anon_mib(c,mem,nano) for c,mem,nano in components)

def available_for_admission(mem):
    return mem["MemAvailable"]+mem.get("ResidentCredit",0)

def wait_available(mem,need_mem,phase,measure=None):
    if phase!="new_start":return mem
    measure=memory_read if measure is None else measure
    for _ in range(15):
        if available_for_admission(mem)>=need_mem:return mem
        time.sleep(3)
        mem=measure()
        h.need(mem["MemTotal"]>=need_mem,"Insufficient total RAM")
    return mem

def capacity_check(s,d,phase):
    policy=s["old_policy"]
    dr=Path(d.run(["info","--format","{{.DockerRootDir}}"],30).strip())
    h.need(dr.is_absolute() and dr.is_dir(),"Unknown Docker storage")
    free=min(shutil.disk_usage(x).free for x in (ROOT,b.STATE,dr))//1048576
    p,sp,r,_=capacity.validated_release(m.narrow(policy),m.PROFILE)
    profile_ids=capacity.validate_project(d,capacity.target(m.PROFILE,"staging"),p,sp,r,{"web","db"})
    need_mem,need_cpu,need_disk=capacity_requirements(policy,phase)
    def measure():
        before=memory_read()
        credit=admission_credit(s,d,profile_ids) if before.get("SwapTotal")==0 else 0
        after=memory_read()
        mem={**after,"MemAvailable":min(before["MemAvailable"],after["MemAvailable"]),
             "ResidentCredit":credit if after.get("SwapTotal")==0 else 0}
        return mem
    mem=measure()
    print(f"CAPACITY {phase}: available {mem['MemAvailable']} MiB + verified resident {mem['ResidentCredit']} MiB / {need_mem} MiB; disk {free}/{need_disk} MiB",flush=True)
    h.need(mem["MemTotal"]>=need_mem and len(os.sched_getaffinity(0))*1000>=need_cpu and free>=need_disk,"Insufficient migration capacity")
    mem=wait_available(mem,need_mem,phase,measure)
    free=min(shutil.disk_usage(x).free for x in (ROOT,b.STATE,dr))//1048576
    h.need(mem["MemAvailable"]>=policy["reserve_mib"] and available_for_admission(mem)>=need_mem and mem["MemTotal"]>=need_mem and len(os.sched_getaffinity(0))*1000>=need_cpu and free>=need_disk,"Insufficient migration capacity")
def verify_legacy_commit(d,s,expected_profile=None):
    # The v1.3 journal is an immutable historical audit anchor. A legitimate
    # profile release subsequent to that cutover must not block v1.4.
    # Reuse the complete old commit verifier with a transient current profile
    # snapshot; never edit the legacy journal or its other checks.
    policy=m.narrow(s["old_policy"])
    snap,rel=m.fixed_snapshot(m.PROFILE,policy)
    if expected_profile is not None:
        h.need(snap==expected_profile,"Profile changed during v1.4 migration")
    m.Ops(d).verify_commit({**s,"profile_sha":snap})
    compose,spec,current,_=capacity.validated_release(policy,m.PROFILE)
    h.need(current==rel,"Current profile release changed")
    capacity.validate_project(d,capacity.target(m.PROFILE,"staging"),compose,spec,current,{"web","db"})
    return snap

def baseline(d):
    s,digest=snapshot();v.compose_plan(s["old_policy"],v.RELEASE);m.validate_journal(s);m.Ops(d).verify_public(s)
    profile_sha=verify_legacy_commit(d,s)
    pre.verify_provisioning(ROOT);capacity_check(s,d,"old_running")
    x=inspect(d);h.need(set(x)=={"app","mongo","mosquitto"},"Unexpected v1.3 services")
    data=disk_path(d);h.need(not exists(data/dyn.FILENAME),"Existing DynSec state; manual review")
    return {"version":1,"phase":"planned","release":v.RELEASE,"legacy_sha":digest,
            "mongo_id":x["mongo"]["Id"],"mongo_mounts":mounts(x["mongo"]),
            "mqtt_volume":str(data),"mqtt_mounts":mounts(x["mosquitto"]),
            "runtime_sha":sha(exact_file(ROOT/"runtime.env",0o600)),
            "passwd_sha":sha(dyn.read_legacy(ROOT/"mqtt/config/passwd")),
            "env_sha":None,"profile_sha":profile_sha}
class Ops:
    def __init__(self,d,*,reuse_images=False):self.d=d;self.reuse_images=reuse_images
    def validate(self,j):
        s,digest=snapshot()
        h.need(set(j)=={"version","phase","release","legacy_sha","mongo_id","mongo_mounts","mqtt_volume","mqtt_mounts","runtime_sha","passwd_sha","env_sha","profile_sha"},"Unexpected v14 journal shape")
        h.need(j["release"]==v.RELEASE and j["legacy_sha"]==digest and j["version"]==1 and j["phase"] in PHASES,"Unexpected v14 journal")
        pre.verify_provisioning(ROOT)
        h.need(exact_file(m.POLICY,0o600)==model.data(m.narrow(s["old_policy"])) and exact_file(b.MARK,0o600)==model.data(m.marker_for(m.narrow(s["old_policy"]),s["old_marker"])),"Legacy policy/marker drift")
        h.need(j["runtime_sha"]==sha(exact_file(ROOT/"runtime.env",0o600)) and j["passwd_sha"]==sha(dyn.read_legacy(ROOT/"mqtt/config/passwd")),"Legacy provisioning drift")
        h.need(str(disk_path(self.d))==j["mqtt_volume"],"MQTT volume identity changed")
        current=m.fixed_snapshot(m.PROFILE,m.narrow(s["old_policy"]))[0]
        if j["phase"]!="completed":h.need(current==j["profile_sha"],"Profile metadata drift")
        x=inspect(self.d)
        h.need(x.get("mongo",{}).get("Id")==j["mongo_id"] and mounts(x["mongo"])==j["mongo_mounts"],"Mongo container or mounts changed")
        h.need(exact_file(BROKER,0o644) in (m.broker_bytes(True),guard.guarded_bytes(m.broker_bytes(True))),"Unreviewed reservation guard")
        if j["phase"] not in ("planned","rolling_back","rolled_back"):
            raw=exact_file(ENV,0o600,4096)
            h.need(j["env_sha"]==sha(raw) and re.fullmatch(rb"IOT_PROVISION_TOKEN=[0-9a-f]{64}\nIOT_DYNSEC_PASSWORD=[0-9a-f]{64}\n",raw)
                   and raw.splitlines()[0].split(b"=")[1]!=raw.splitlines()[1].split(b"=")[1],"Provisioning secret material drift")
            h.need(exact_file(PRIVATE,0o600)==plan(s,False) and exact_file(PUBLIC,0o600)==plan(s,True),"Staged Compose drift")
        return s,x
    def cmd(self,path,new=True):
        args=prep.compose_cmd(ROOT)[:-2]
        if new:args+=["--env-file",str(ENV)]
        return args+["-f",str(path)]
    def verify_staged_images(self):
        # Digest lookup, exact image identity and deployment contract, no tag
        # or rebuild. A reviewed retry has already pulled these images.
        prep.verify_image(self.d,v.RELEASE)
        app_info=decode(self.d.run(["image","inspect",v.RELEASE["images"]["app"]],30).encode())[0]
        app_cfg=app_info["Config"]
        self.verify_release_labels(app_cfg.get("Labels",{}),"app")
        info=decode(self.d.run(["image","inspect",v.RELEASE["images"]["provisioner"]],30).encode())[0]
        cfg=info["Config"];labels=cfg.get("Labels",{});self.verify_release_labels(labels,"provisioner")
        h.need(info["Os"]=="linux" and info["Architecture"]=="amd64" and cfg["User"]=="10001:10001" and labels.get("org.opencontainers.image.revision")==v.RELEASE["release"] and labels.get("org.opencontainers.image.source")=="https://github.com/peppa2k3/iot-platform" and cfg.get("Cmd")==["python3","-I","-B","/app/service.py"],"Unexpected sidecar image")
        ids=(app_info.get("Id"),info.get("Id"))
        h.need(all(type(x) is str and re.fullmatch(r"sha256:[0-9a-f]{64}",x) for x in ids) and ids[0]!=ids[1],"Unexpected local image IDs")
        return ids
    def stage(self,j):
        s,_=self.validate(j)
        h.need(not any(exists(p) for p in (ENV,PRIVATE,PUBLIC,CONF)),"Existing v14 artifacts; operator review")
        if not self.reuse_images:
            for image in v.RELEASE["images"].values():self.d.run(["pull",image],600)
        self.verify_staged_images()
        capacity_check(s,self.d,"old_running")
        CONF.mkdir(mode=0o755);os.chmod(CONF,0o755)
        atomic_write(CONF/"mosquitto-dynsec.conf",CONFIG.read_bytes());os.chmod(CONF/"mosquitto-dynsec.conf",0o644)
        atomic_write(ENV,("IOT_PROVISION_TOKEN="+secrets.token_hex(32)+"\nIOT_DYNSEC_PASSWORD="+secrets.token_hex(32)+"\n").encode())
        atomic_write(PRIVATE,plan(s,False));atomic_write(PUBLIC,plan(s,True));j["env_sha"]=sha(exact_file(ENV,0o600,4096))
    def verify_release_labels(self,labels,role):
        h.need(labels.get("org.opencontainers.image.revision")==v.RELEASE["release"]
               and labels.get("org.opencontainers.image.source")=="https://github.com/peppa2k3/iot-platform"
               and labels.get("org.opencontainers.image.version")=="1.4-owner-management"
               and labels.get("io.github.peppa2k3.iot-platform.role")==role,"Image provenance/role/version label differs")
    def stop_legacy(self,j):
        s,_=self.validate(j)
        self.d.run(self.cmd(m.PUBLIC,False)+["stop","app","mosquitto"],360)
        _,x=self.validate(j)
        h.need(not x["app"]["State"]["Running"] and not x["mosquitto"]["State"]["Running"],"Legacy app/broker did not stop")
        capacity_check(s,self.d,"new_start")
    def initialize(self,j):
        _,x=self.validate(j);h.need(not x["mosquitto"]["State"]["Running"],"Broker must be offline")
        raw=exact_file(ENV,0o600,4096).decode().splitlines()
        h.need(len(raw)==2 and raw[0].startswith("IOT_PROVISION_TOKEN=") and raw[1].startswith("IOT_DYNSEC_PASSWORD="),"Invalid provision secrets")
        dyn.install_initial_config(ROOT/"mqtt/config/passwd",Path(j["mqtt_volume"]),raw[1].split("=",1)[1])
    def start(self,j,public):
        s,_=self.validate(j);path=PUBLIC if public else PRIVATE
        h.need(exact_file(path,0o600)==plan(s,public),"Fixed Compose plan changed")
        h.need(exact_file(CONF/"mosquitto-dynsec.conf",0o644)==CONFIG.read_bytes(),"Fixed broker config changed")
        # Preserve existing Mongo container. Compose no-deps means no
        # recreation of database even when app config changes.
        self.d.run(self.cmd(path)+["up","-d","--no-deps","--no-build","--pull","never","--wait","--wait-timeout","240","mosquitto"],300)
        self.d.run(self.cmd(path)+["up","-d","--no-deps","--no-build","--pull","never","--wait","--wait-timeout","240","provisioner","app"],300)
    def start_private(self,j):
        s,x=self.validate(j)
        h.need(not x["app"]["State"]["Running"] and not x["mosquitto"]["State"]["Running"],"Legacy services not stopped")
        capacity_check(s,self.d,"new_start")
        self.start(j,False)
    def start_public(self,j):self.start(j,True)
    def verify(self,j,public):
        s,x=self.validate(j);wanted=v.compose_plan(s["old_policy"],v.RELEASE,public=public)["services"]
        h.need(set(x)==set(wanted),"Missing or unknown IoT services")
        for name,c in x.items():
            labels=c["Config"]["Labels"];host=c["HostConfig"];mem,cpu=v.CAPS[name]
            h.need(c["Config"]["Image"]==wanted[name]["image"] and c["State"]["Running"] and c["State"]["Health"]["Status"]=="healthy" and host["Memory"]==mem*1048576 and host["NanoCpus"]==cpu*1000000 and host["PidsLimit"]==v.PIDS[name] and host["Privileged"] is False,"IoT service identity/health/cap mismatch")
            h.need(all(labels.get(k)==val for k,val in wanted[name]["labels"].items()) and not any(k.startswith(("traefik.http.","traefik.tcp.")) and k not in wanted[name]["labels"] for k in labels),"IoT route drift")
            nets={v.PROJECT+"_app"};ports={}
            if public and name=="app":nets.add(s["old_policy"]["proxy"]["network"])
            if public and name=="mosquitto":nets.add(v.PROJECT+"_device_ingress");ports={"8883/tcp"}
            h.need(set(c["NetworkSettings"]["Networks"])==nets and set(k for k,z in (host.get("PortBindings") or {}).items() if z)==set(ports),"Unexpected IoT ingress")
            if name!="mongo":
                h.need(host["ReadonlyRootfs"] is True and "ALL" in host["CapDrop"] and c["Config"]["User"]==wanted[name]["user"],"Service sandbox lost")
                expected_binds={a["target"]:a["source"] for a in wanted[name].get("volumes",[]) if isinstance(a,dict)}
                actual_binds={a["Destination"]:a["Source"] for a in c["Mounts"] if a["Type"]=="bind" and a["RW"] is False}
                h.need(actual_binds==expected_binds and all(a["Type"]!="bind" or not a["RW"] for a in c["Mounts"]),"Unexpected runtime bind mount")
                if name in ("app","provisioner"):h.need(len(c["Mounts"])==len(expected_binds),"Unexpected app or sidecar storage")
                if public and name=="mosquitto":
                    h.need(all(z["HostPort"]=="8883" for z in host["PortBindings"]["8883/tcp"]),"Unexpected TLS port")
            if name=="mosquitto":
                h.need(any(z["Destination"]=="/mosquitto/data" and z["Source"]==j["mqtt_volume"] for z in c["Mounts"]),"MQTT persistent volume changed")
        self.d.run(self.cmd(PUBLIC if public else PRIVATE)+["exec","-T","app","node","-e",OWNER],60)
        profile_policy=m.narrow(s["old_policy"])
        p,sp,profile,_=capacity.validated_release(profile_policy,m.PROFILE)
        capacity.validate_project(self.d,capacity.target(m.PROFILE,"staging"),p,sp,profile,{"web","db"})
        m.route_probe(s["old_policy"]["aliases"][m.PROFILE]["domain"],"/health",m.ref_marker(profile["images"]["web"]))
    def verify_private(self,j):self.verify(j,False)
    def verify_public(self,j):
        self.verify(j,True)
        marker=m.ref_marker(v.RELEASE["images"]["app"])
        m.route_probe(v.DOMAIN,"/health",marker)
        opener=build_opener(ProxyHandler({}),m.NoRedirect())
        req=Request("https://"+v.DOMAIN+"/health?infra_check="+secrets.token_hex(8),headers={"Cache-Control":"no-cache"})
        with opener.open(req,timeout=8) as response:
            h.need(response.status==200 and response.headers.get("X-Infra-Staging-Revision")==marker
                   and json.loads(response.read(4096))=={"mongo":True,"mqtt":True,"credentials":True},"Public credential readiness not verified")
        import ssl,socket
        ctx=ssl.create_default_context(cafile=str(ROOT/"mqtt/certs/ca.crt"))
        with socket.create_connection(("127.0.0.1",8883),timeout=8) as sock:
            with ctx.wrap_socket(sock,server_hostname=v.DOMAIN):pass
    def install_reservation(self,j):
        self.validate(j)
        want=guard.guarded_bytes(m.broker_bytes(True))
        if exact_file(BROKER,0o644)!=want:
            # Atomic source replacement, while global broker lock is held.
            fd,tmp=tempfile.mkstemp(dir=BROKER.parent)
            try:
                with os.fdopen(fd,"wb") as f:f.write(want);f.flush();os.fchmod(f.fileno(),0o644);os.fsync(f.fileno())
                os.replace(tmp,BROKER)
                directory=os.open(BROKER.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
                try:os.fsync(directory)
                finally:os.close(directory)
            finally:
                if os.path.exists(tmp):os.unlink(tmp)
        old_guard.verify_no_serve_processes()
        h.need(exact_file(BROKER,0o644)==want,"Reservation install failed")
    def report_failure(self,j,exc):
        category=type(exc).__name__
        category=category if category in CATEGORIES else "Other"
        h.need(j["phase"] in PHASES,"Unknown diagnostic phase")
        if exists(FAILURE):exact_file(FAILURE,0o600,4096)
        atomic_write(FAILURE,model.data({"version":1,"phase":j["phase"],"category":category}))
    def restore_legacy(self,j):
        s,x=self.validate(j)
        h.need(j["phase"]=="rolling_back","Only precommit rollback authorized")
        if "provisioner" in x:
            h.need(x["provisioner"]["Config"]["Image"]==v.RELEASE["images"]["provisioner"],"Unknown sidecar")
            self.d.run(["stop",x["provisioner"]["Id"]],120)
            self.d.run(["rm",x["provisioner"]["Id"]],120)
        self.d.run(self.cmd(m.PUBLIC,False)+["up","-d","--no-deps","--no-build","--pull","never","--wait","--wait-timeout","240","mosquitto"],300)
        self.d.run(self.cmd(m.PUBLIC,False)+["up","-d","--no-deps","--no-build","--pull","never","--wait","--wait-timeout","240","app"],300)
        # Keep initialized DynSec state for review; never erase credentials.
    def verify_legacy(self,j):
        s,_=self.validate(j);m.Ops(self.d).verify_public(s);verify_legacy_commit(self.d,s,j["profile_sha"])
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group();group.add_argument("--apply",action="store_true");group.add_argument("--status",action="store_true");group.add_argument("--recover",action="store_true")
    args=parser.parse_args()
    try:
        h.need(os.geteuid()==0 and (b.STATE/"lock").is_file(),"Root host required")
        os.umask(0o077)
        with operation_lock(False):
            d=Docker(config_dir=str(b.ROOT/"registry"));ops=Ops(d)
            if exists(STATE):
                j=decode(exact_file(STATE,0o600));ops.validate(j)
                if args.status:
                    if j["phase"]=="completed":ops.verify_public(j)
                    print(json.dumps({"phase":j["phase"],"release":v.RELEASE["release"]}));return
                h.need(args.recover,"Migration already attempted; local administrator review required")
                if j["phase"] in POST_COMMIT:forward(j,ops,save)
                else:recover(j,ops,save)
                return
            h.need(not args.recover,"No recovery journal")
            j=baseline(d)
            if args.status:print(json.dumps({"phase":"not_started","release":v.RELEASE["release"]}));return
            if not args.apply:print("DRY RUN PASS: exact v1.3 active; no changes");return
            save(j);converge(j,ops,save);print("IOT V14 MIGRATION PASS")
    except BaseException as exc:
        phase="unverified";category=type(exc).__name__
        category=category if category in CATEGORIES else "Other"
        try:
            j=decode(exact_file(STATE,0o600))
            if j.get("phase") in PHASES:phase=j["phase"]
            if exists(FAILURE):
                f=decode(exact_file(FAILURE,0o600,4096))
                if type(f) is dict and set(f)=={"version","phase","category"} and f["version"]==1 and f["phase"] in PHASES and f["category"] in CATEGORIES:
                    print(json.dumps({"last_migration_failure":{"phase":f["phase"],"category":f["category"]}}),flush=True)
        except BaseException:pass
        print(json.dumps({"result":"refused_or_failed","phase":phase,"category":category}),flush=True)
        parser.exit(1,"IoT v1.4 migration failed or refused; no static rollback after public commit.\n")
if __name__=="__main__":main()
