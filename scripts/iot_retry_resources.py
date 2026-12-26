"""Read-only reuse gate for an exact, rolled-back IoT candidate.

The caller must hold the existing control lock. No resource is started,
created, pulled, removed, or modified here. Fail closed on incomplete or
foreign namespace ownership.
"""
from pathlib import Path
import re
from scripts import prepare_iot_real as prep, bootstrap_pilot as h
from control_v2 import iot_real_candidate as real
from infra_deploy.protocol import decode

PROJECT=real.PROJECT
PROJECT_LABEL="com.docker.compose.project"
SERVICE_LABEL="com.docker.compose.service"
PRIVATE_NETWORK=PROJECT+"_app"
ALLOWED_VOLUMES={PROJECT+"_mongo":"mongo",PROJECT+"_mqtt":"mqtt"}
ALLOWED_NETWORKS={PRIVATE_NETWORK:"app",PROJECT+"_device_ingress":"device_ingress"}

def prefixed(name):
    return name==PROJECT or name.startswith((PROJECT+"-",PROJECT+"_"))

def listed(docker,kind):
    if kind=="container":
        base=["ps","-a"]
        field="Names"
    else:
        base=[kind,"ls"]
        field="Name"
    fmt=["--format","{{."+field+"}}"]
    all_names=docker.run(base+fmt,30).splitlines()
    owned=docker.run(base+["--filter","label="+PROJECT_LABEL+"="+PROJECT]+fmt,30).splitlines()
    for names in (all_names,owned):
        h.need(len(names)==len(set(names)) and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*",x) for x in names),
               "Unexpected Docker namespace inventory")
    return {x for x in all_names if prefixed(x)} | set(owned)

def inspect(docker,kind,name):
    data=decode(docker.run(["inspect","--type",kind,name],30).encode())
    h.need(type(data) is list and len(data)==1 and type(data[0]) is dict,"Unexpected Docker inspection")
    return data[0]

def validate_stopped_candidate(policy,release,docker,root=Path(real.BASE)):
    state,_=prep.checked_candidate(policy,root)
    h.need(state["phase"]=="stopped" and state["release"]==release,
           "Retry requires stopped candidate with identical reviewed release")
    return validate_stopped_resources(policy,release,docker,root)

def validate_stopped_resources(policy,release,docker,root=Path(real.BASE)):
    """Validate exact stopped resources only; transition caller verifies journal bytes separately."""
    expected=real.compose_plan(policy,release)[0]["services"]
    names=listed(docker,"container")
    ids={}; services=set(); mounted={}
    for name in sorted(names):
        o=inspect(docker,"container",name)
        labels=o["Config"]["Labels"];service=labels.get(SERVICE_LABEL)
        h.need(service in expected and service not in services and
               name==PROJECT+"-"+service+"-1" and o["Name"]=="/"+name and
               labels.get(PROJECT_LABEL)==PROJECT and
               str(labels.get("com.docker.compose.oneoff","")).lower()=="false" and
               labels.get("com.docker.compose.container-number")=="1" and
               labels.get("traefik.enable")=="false" and
               not any(k.startswith(("traefik.http.","traefik.tcp.","traefik.udp.")) for k in labels),
               "Unexpected candidate container label, name or service")
        cid=o["Id"];h.need(type(cid) is str and re.fullmatch(r"[0-9a-f]{64}",cid) and cid not in ids.values(),
                            "Unexpected candidate container identity")
        config=expected[service];host=o["HostConfig"];s=o["State"];net=o["NetworkSettings"]
        mem,cpu=real.CAPS[service]
        h.need(o["Config"]["Image"]==config["image"] and host.get("Memory")==mem*1024*1024
               and host.get("NanoCpus")==cpu*1000000 and host.get("PidsLimit")==config["pids_limit"]
               and host.get("Privileged") is False and host.get("NetworkMode")==PRIVATE_NETWORK
               and host.get("RestartPolicy",{}).get("Name")==config["restart"]
               and not any((host.get("PortBindings") or {}).values()) and not host.get("PublishAllPorts")
               and not any((net.get("Ports") or {}).values())
               and set(net["Networks"])<= {PRIVATE_NETWORK}
               and s["Running"] is False and s["Restarting"] is False
               and s.get("Paused") is False and s.get("Dead") is False
               and s["Status"] in ("created","exited") and s.get("Pid")==0,
               "Retry candidate is not exact, stopped and private")
        if service in ("app","mosquitto"):
            h.need(host.get("ReadonlyRootfs") is True and "ALL" in (host.get("CapDrop") or []),
                   "Candidate read-only/no-capability guard differs")
        # Existing named data volumes must be exactly the reviewed mounts.
        wanted={PROJECT+"_"+v.split(":",1)[0]:v.split(":",1)[1]
                for v in config.get("volumes",[]) if type(v) is str}
        actual={}
        binds={v["target"]:v["source"] for v in config.get("volumes",[]) if type(v) is dict}
        actual_binds={}
        image=inspect(docker,"image",config["image"])
        h.need(image.get("Id")==o.get("Image") and type(image.get("Id")) is str
               and re.fullmatch(r"sha256:[0-9a-f]{64}",image["Id"]),
               "Candidate image identity differs from pinned local digest")
        declared=image.get("Config",{}).get("Volumes") or {}
        h.need(type(declared) is dict and all(type(dest) is str and dest.startswith("/") for dest in declared),
               "Unexpected pinned image volume declaration")
        declared_anon=set(declared)-set(binds)-set(wanted.values())
        anonymous={}
        for m in o.get("Mounts",[]):
            if m.get("Type")=="bind":
                dest=m.get("Destination")
                h.need(dest in binds and dest not in actual_binds and m.get("Source")==binds[dest] and m.get("RW") is False,
                       "Unexpected candidate bind mount")
                actual_binds[dest]=m["Source"]
            elif m.get("Type")=="volume":
                v=m.get("Name")
                if v in wanted:
                    h.need(v not in actual and m.get("Destination")==wanted[v],"Unexpected candidate named data mount")
                    actual[v]=m
                else:
                    # Upstream pinned image-declared VOLUME paths may create
                    # anonymous local volumes (Mongo configdb, broker logs,
                    # etc.). Only the exact image metadata may authorize them,
                    # and the volume must be exclusive to this exact container.
                    dest=m.get("Destination")
                    h.need(dest in declared_anon and dest not in anonymous.values()
                         and type(v) is str and re.fullmatch(r"[0-9a-f]{64}",v) and v not in anonymous,
                         "Unexpected candidate volume mount")
                    anonymous[v]=dest
            else:
                h.need(False,"Unexpected candidate mount type")
        for v in anonymous:
            vol=inspect(docker,"volume",v)
            vl=vol.get("Labels") or {}
            h.need(vol.get("Name")==v and vol.get("Driver")=="local" and not vol.get("Options")
                   and not vl.get(PROJECT_LABEL),"Unexpected anonymous candidate volume ownership")
            users=set(docker.run(["ps","-aq","--no-trunc","--filter","volume="+v],30).splitlines())
            h.need(users=={cid},"Unexpected anonymous candidate volume attachment")
        h.need(actual_binds==binds and set(actual)==set(wanted),"Missing candidate named volume mount")
        for v in wanted:
            mounted[v]=cid
        services.add(service);ids[name]=cid
    volumes=listed(docker,"volume")
    h.need(volumes<=set(ALLOWED_VOLUMES) and set(mounted)<=volumes,"Unexpected candidate volume namespace")
    for name in sorted(volumes):
        o=inspect(docker,"volume",name);labels=o.get("Labels") or {}
        h.need(o.get("Name")==name and o.get("Driver")=="local" and not o.get("Options")
               and labels.get(PROJECT_LABEL)==PROJECT and labels.get("com.docker.compose.volume")==ALLOWED_VOLUMES[name],
               "Unexpected candidate volume ownership")
        users=set(docker.run(["ps","-aq","--no-trunc","--filter","volume="+name],30).splitlines())
        h.need(users<=({mounted[name]} if name in mounted else set()),"Foreign candidate volume attachment")
    networks=listed(docker,"network")
    h.need(networks<=set(ALLOWED_NETWORKS),"Unexpected candidate network namespace")
    for name in sorted(networks):
        o=inspect(docker,"network",name);labels=o.get("Labels") or {}
        users=set((o.get("Containers") or {}).keys())
        h.need(o.get("Name")==name and o.get("Driver")=="bridge"
               and o.get("Internal") is (name==PRIVATE_NETWORK)
               and labels.get(PROJECT_LABEL)==PROJECT and labels.get("com.docker.compose.network")==ALLOWED_NETWORKS[name]
               and users<=(set(ids.values()) if name==PRIVATE_NETWORK else set()),
               "Unexpected candidate network ownership or attachment")
        # Docker network inspect may omit stopped endpoints; querying the
        # container filter additionally catches foreign stopped attachments.
        users=set(docker.run(["ps","-aq","--no-trunc","--filter","network="+name],30).splitlines())
        h.need(users<=(set(ids.values()) if name==PRIVATE_NETWORK else set()),"Foreign candidate network attachment")
    if names:
        h.need(PRIVATE_NETWORK in networks,"Missing private candidate network")
    return {"containers":ids,"volumes":sorted(volumes),"networks":sorted(networks)}
