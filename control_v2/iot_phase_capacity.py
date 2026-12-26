"""Conservative, read-only phase admission for the locked maintenance cutover.

Only successful init/migrate containers are excluded. No subtracting measured
memory usage, reclaimable cache, swap, or presumed services from a hard limit.
Callers must hold the existing broker lock and ensure no competing admin
Docker action or candidate has started before these checks.
"""
import json
import os
from pathlib import Path
import shutil
from . import model, iot_real_candidate as real
from infra_deploy.protocol import require, target, decode, permitted_release
from scripts import bootstrap_control as b
from scripts.upgrade_control_router import exact_file, sha

PROFILE = "personal-profile"
PROFILE_ACTIVE = (832, 1050)
PROFILE_FULL = model.TYPES["profile-pg-v1"]
DEMO = model.TYPES["web8080-v1"]
REAL = (real.MEM, real.CPU)

# Fetch only fields required to prove admission. Never inspect environment
# variables, mount contents or full container configurations.
FIELDS = ["Id", "Config.Image", "Config.Labels", "HostConfig.Memory",
          "HostConfig.NanoCpus", "HostConfig.CpuQuota", "HostConfig.CpuPeriod",
          "HostConfig.RestartPolicy.Name", "State.Status", "State.Running",
          "State.Restarting", "State.ExitCode", "State.Health", "State.OOMKilled", "State.Pid"]
# Health is absent (not null) in the Docker JSON for one-shot containers
# without a healthcheck. Go template dot traversal fails on an absent map
# key; index returns nil, which JSON encodes as null.
FORMAT = "\n".join("{{json (index .State \"Health\")}}" if name=="State.Health" else "{{json ."+name+"}}" for name in FIELDS)

def validated_release(policy, app, root=None, state=None):
    root = b.ROOT if root is None else root
    state = b.STATE if state is None else state
    alias = policy["aliases"][app]
    binding = model.binding(policy, app, alias["repo"], alias["template"])
    cfg = root/"apps"/app/"staging"
    compose, spec = model.render(policy, binding)
    for path, value in ((cfg.parent/"binding.json",binding),
                        (cfg/"compose.yml",compose),(cfg/"manifest.json",spec)):
        require(exact_file(path,0o600)==model.data(value),"Managed template drift")
    runtime=exact_file(cfg/"runtime.env",0o600,4096)
    require(exact_file(cfg/"runtime.sha256",0o600,128)==(sha(runtime)+"\n").encode(),"Runtime digest drift")
    journal_dir=state/"releases"/app/"staging"
    journal=decode(exact_file(journal_dir/"state.json",0o600))
    require(type(journal) is dict and set(journal)=={"current","previous","pending"}
            and journal["current"] is not None and journal["pending"] is None,"Managed release not settled")
    for release in (journal["current"],journal["previous"]):
        if release is not None:
            permitted_release(release,spec)
    expected_env="".join(f'{spec["images"][k]["variable"]}={v}\n'
                        for k,v in sorted(journal["current"]["images"].items())).encode()
    require(exact_file(journal_dir/"release.env",0o600)==expected_env,"Managed release environment drift")
    return compose,spec,journal["current"],runtime

def inspect_project(docker,project):
    ids=docker.run(["ps","-aq","--filter","label=com.docker.compose.project="+project],30).splitlines()
    require(len(ids)==len(set(ids)) and len(ids)<=4,"Unexpected project container count")
    result={}
    for cid in ids:
        require(bool(cid) and all(c in "0123456789abcdef" for c in cid) and 12<=len(cid)<=64,
                "Unexpected Docker container identifier")
        raw=docker.run(["inspect","--format",FORMAT,cid],30)
        parts=raw.splitlines()
        require(len(parts)==len(FIELDS),"Unexpected Docker inspection output")
        obj=dict(zip(FIELDS,[json.loads(x) for x in parts]))
        labels=obj["Config.Labels"]
        require(isinstance(labels,dict) and labels.get("com.docker.compose.project")==project
                and str(obj["Id"]).startswith(cid),"Container project identity differs")
        service=labels.get("com.docker.compose.service")
        require(type(service) is str and service not in result,"Duplicate or missing service")
        result[service]=obj
    return result

def cgroup_limits(container, mem, nano, proc_root=Path("/proc"), cg_root=Path("/sys/fs/cgroup")):
    """Verify active kernel limits, rather than Docker's intended settings."""
    pid=container["State.Pid"]
    cid=container["Id"]
    require(type(pid) is int and pid>0 and type(cid) is str and len(cid)==64
            and all(c in "0123456789abcdef" for c in cid),"Invalid active container PID or identity")
    memberships={}
    for line in (proc_root/str(pid)/"cgroup").read_text().splitlines():
        parts=line.split(":",2)
        require(len(parts)==3,"Invalid cgroup membership")
        _,controllers,name=parts
        require(name.startswith("/") and ".." not in Path(name).parts,"Invalid active cgroup path")
        for controller in controllers.split(","):
            require(controller not in memberships,"Duplicate controller membership")
            memberships[controller]=name
    def located(base,name):
        require(cid in Path(name).parts or ("docker-"+cid+".scope") in Path(name).parts,
                "Active cgroup not bound to inspected container")
        base=base.resolve()
        path=(base/name.lstrip("/")).resolve()
        require(path.is_relative_to(base),"Cgroup path escaped controller")
        return path
    if "" in memberships and (cg_root/"cgroup.controllers").exists():
        path=located(cg_root,memberships[""])
        memory=(path/"memory.max").read_text().strip()
        cpu=(path/"cpu.max").read_text().strip().split()
        require(len(cpu)==2,"Unexpected cgroup v2 CPU limit")
        quota,period=cpu
    else:
        require("memory" in memberships and "cpu" in memberships,"Missing cgroup v1 memory/CPU controllers")
        mem_path=located(cg_root/"memory",memberships["memory"])
        cpu_base=cg_root/"cpu"
        if not cpu_base.exists():
            cpu_base=cg_root/"cpu,cpuacct"
        cpu_path=located(cpu_base,memberships["cpu"])
        memory=(mem_path/"memory.limit_in_bytes").read_text().strip()
        quota=(cpu_path/"cpu.cfs_quota_us").read_text().strip()
        period=(cpu_path/"cpu.cfs_period_us").read_text().strip()
    require(memory.isdigit() and int(memory)==mem,"Actual cgroup hard memory cap differs")
    require(quota.isdigit() and period.isdigit() and int(period)>0 and int(quota)>0
            and int(quota)*1_000_000_000==int(period)*nano,
            "Actual cgroup hard CPU cap differs")

def validate_project(docker, project, compose, spec, release, running):
    expected={**spec["static_images"],**release["images"]}
    services=compose["services"]
    actual=inspect_project(docker,project)
    require(set(expected)==set(services)==set(actual),"Unknown or missing project services")
    for name,container in actual.items():
        conf=services[name]
        mem=int(conf["mem_limit"][:-1])*1024*1024
        nano=round(conf["cpus"]*1_000_000_000)
        require(container["Config.Image"]==expected[name]
                and container["HostConfig.Memory"]==mem
                and container["HostConfig.NanoCpus"]==nano
                and container["HostConfig.CpuQuota"]==0 and container["HostConfig.CpuPeriod"]==0
                and container["HostConfig.RestartPolicy.Name"]==conf["restart"],
                "Managed service image, hard resource caps or restart policy differ")
        require(container["State.Restarting"] is False and container["State.OOMKilled"] is False,
                "Managed service restarting or OOM killed")
        if name in running:
            require(container["State.Running"] is True and container["State.Status"]=="running"
                    and isinstance(container["State.Health"],dict)
                    and container["State.Health"]["Status"]=="healthy","Expected healthy active service")
            cgroup_limits(container,mem,nano)
        else:
            require(container["State.Running"] is False and container["State.Status"]=="exited"
                    and container["State.ExitCode"] in ((0,143) if name=="web" and not running else (0,)),"Expected successful stopped service")
    return {name:obj["Id"] for name,obj in actual.items()}

def validate_live_projects(policy,docker,demo_running=True,root=None,state=None):
    """Check both named projects against settled, exact root-owned metadata."""
    from scripts.preflight_control_iot_real import DEMO_RELEASE
    model.policy(policy)
    require(policy["aliases"][PROFILE]["template"]=="profile-pg-v1"
            and policy["aliases"][real.APP]["template"]=="web8080-v1","Unexpected live binding")
    c,s,r,_=validated_release(policy,PROFILE,root,state)
    profile=validate_project(docker,target(PROFILE,"staging"),c,s,r,{"web","db"})
    if demo_running:
        c,s,r,env=validated_release(policy,real.APP,root,state)
        require(r==DEMO_RELEASE and env==b"","Unexpected enrolled demo release")
    else:
        # The transaction archives previously verified demo metadata before
        # stopping the exact container. Verify it against the old binding
        # and immutable release constant; never infer identity from labels.
        alias=policy["aliases"][real.APP]
        c,s=model.render(policy,model.binding(policy,real.APP,alias["repo"],alias["template"]))
        r=DEMO_RELEASE
        permitted_release(r,s)
    demo=validate_project(docker,target(real.APP,"staging"),c,s,r,{"web"} if demo_running else set())
    return {"profile":profile,"demo":demo}

def requirements(policy,phase):
    model.policy(policy)
    if phase=="before_stop":
        # The old phase must fit, but require the larger next phase now
        # rather than stopping demo on a known-insufficient host.
        components=(PROFILE_ACTIVE,REAL)
        require(REAL[0]>=DEMO[0] and REAL[1]>=DEMO[1],"Unexpected phase limits")
    elif phase=="after_stop":
        components=(PROFILE_ACTIVE,REAL)
    elif phase=="future_profile":
        # Explicitly conservative. No credit from existing running IoT memory.
        components=(PROFILE_FULL,REAL)
    else:
        require(False,"Unexpected capacity phase")
    mem=sum(x[0] for x in components)
    cpu=sum(x[1] for x in components)
    return mem+policy["reserve_mib"],cpu,policy["min_free_mib"]+2048

def validate_capacity(policy,available,total,cpus,free,phase):
    mem,cpu,disk=requirements(policy,phase)
    require(all(type(x) is int and x>=0 for x in (available,total,cpus,free)) and available<=total,
            "Invalid host capacity measurement")
    require(cpus*1000>=cpu,"Insufficient logical CPUs for capacity phase")
    require(total>=mem and available>=mem,"Insufficient available RAM for capacity phase and reserve")
    require(free>=disk,"Insufficient free disk for capacity phase and rollback")
    return mem,cpu,disk

def measure_host_capacity(policy,docker,phase):
    values={}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name,_,value=line.partition(":")
        if name in ("MemAvailable","MemTotal"):
            fields=value.split()
            require(len(fields)==2 and fields[1]=="kB" and fields[0].isdigit(),"Invalid memory measurement")
            values[name]=int(fields[0])//1024
    require(set(values)=={"MemAvailable","MemTotal"},"Missing memory measurement")
    root=docker.run(["info","--format","{{.DockerRootDir}}"],30).strip()
    require(root.startswith("/") and Path(root).is_dir(),"Cannot inspect Docker storage")
    free=min(shutil.disk_usage(x).free for x in (b.ROOT,b.STATE,Path(root)))//(1024*1024)
    cpus=len(os.sched_getaffinity(0))
    out=requirements(policy,phase)
    print(f"CAPACITY {phase}: RAM {values['MemAvailable']}/{out[0]} MiB, CPU {cpus*1000}/{out[1]}m, disk {free}/{out[2]} MiB",flush=True)
    return validate_capacity(policy,values["MemAvailable"],values["MemTotal"],cpus,free,phase)
