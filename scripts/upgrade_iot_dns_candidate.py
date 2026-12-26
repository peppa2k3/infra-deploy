#!/usr/bin/env python3
"""Root-admin, stopped-candidate-only upgrade to the reviewed DNS-qualified app.

The existing broker lock is held through journal and container changes.
An interruption is recoverable by rerunning --apply (complete forward) or
--apply --rollback (restore legacy), provided the demo remains healthy and
all journal/resource invariants still match. Never starts a service.
"""
import argparse
import os
from pathlib import Path
import sys
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts import migrate_iot_real as m, prepare_iot_real as prep, iot_retry_resources as resources
from scripts import preflight_control_iot_real as pre, bootstrap_control as b, bootstrap_pilot as h
from scripts.upgrade_control_router import exact_file, operation_lock, sha, BROKER
from control_v2 import iot_real_candidate as real, model
from control_v2.iot_real_release import APPROVED_RELEASE, LEGACY_RELEASE
from infra_deploy.engine import atomic_write, Docker
from infra_deploy.protocol import decode, Rejected

ROOT=Path(real.BASE)
TRANSITION=ROOT/"dns-candidate-transition.json"
FILES=(prep.COMPOSE,prep.STATE,m.PUBLIC.name,m.STATE.name)
PROVISIONED=("runtime.env","runtime.sha256","mongo-init.js",
 "mqtt/config/acl","mqtt/config/mosquitto.conf","mqtt/config/passwd",
 "mqtt/certs/ca.crt","mqtt/certs/server.crt","mqtt/certs/server.key")

def exists(path):
    return path.exists() or path.is_symlink()

def provision_snapshot(root):
    pre.verify_provisioning(root)
    return {n:sha((root/n).read_bytes()) for n in PROVISIONED}

def snapshots(s,public_present):
    old=s["old_policy"];result={}
    for release,key in ((LEGACY_RELEASE,"old"),(APPROVED_RELEASE,"new")):
        compose=model.data(real.compose_plan(old,release)[0])
        public=model.data(real.compose_plan(old,release,public=True)[0])
        result[key]={
            prep.COMPOSE:compose,prep.STATE:model.data(prep.journal(old,release,compose,"stopped")),
            m.PUBLIC.name:public if public_present else None,
            m.STATE.name:model.data({**s,"release":release})}
    h.need(LEGACY_RELEASE!=APPROVED_RELEASE,"Release constants do not identify a reviewed upgrade")
    # Dependencies, resource limits, host binds and all non-app services must
    # be byte-identical. This tool is not a general migration engine.
    for public in (False,True):
        a=real.compose_plan(old,LEGACY_RELEASE,public=public)[0]
        z=real.compose_plan(old,APPROVED_RELEASE,public=public)[0]
        prior=a["services"].pop("app");after=z["services"].pop("app")
        h.need(a==z,"Non-app migration is not authorized")
        for field in ("image","environment","labels"):
            prior.pop(field,None);after.pop(field,None)
        h.need(prior==after,"App service shape changed")
    return result

def hashes(plans):
    return {key:{name:sha(raw) if raw is not None else None for name,raw in plan.items()}
            for key,plan in plans.items()}

def current_bytes(root,name):
    path=root/name
    return exact_file(path,0o600) if exists(path) else None

def verify_host(s,d):
    # Validate exact restored host without coupling to the possibly mixed
    # candidate metadata during transition recovery.
    p=s["old_policy"]
    h.need(s["phase"]=="rolled_back" and s["release"]==LEGACY_RELEASE,"Expected exact rolled-back legacy release")
    m.validates_installed(s)
    h.need(exact_file(m.POLICY,0o600)==model.data(p)
           and exact_file(b.MARK,0o600)==model.data(s["old_marker"])
           and exact_file(BROKER,0o644)==m.broker_bytes(False),"Restored control policy or broker differs")
    c,r=m.demo_locations(s)
    h.need(c==m.DEMO_CONFIG and r==m.DEMO_STATE,"Demo metadata not restored")
    for app,key in ((real.APP,"demo_sha"),(m.PROFILE,"profile_sha")):
        snap,release=m.fixed_snapshot(app,p)
        h.need(snap==s[key],"Managed metadata differs")
        if app==m.PROFILE:
            m.route_probe(p["aliases"][app]["domain"],"/health",m.ref_marker(release["images"]["web"]))
    ops=m.Ops(d);ops.demo_ids(s);ops.verify_demo(s)

def container_snapshot(policy,release,d,root):
    storage={}
    for name in resources.listed(d,"container"):
        obj=resources.inspect(d,"container",name)
        labels=obj["Config"]["Labels"]
        service=labels["com.docker.compose.service"]
        mounts=sorted((x.get("Type"),x.get("Name") or x.get("Source"),x["Destination"],x.get("RW"))
                      for x in obj.get("Mounts",[]))
        if service=="app":
            h.need(not mounts,"App data mounts require separately reviewed migration")
        else:
            storage[name]={"id":obj["Id"],"mounts":[list(x) for x in mounts]}
    return storage

def verify_app_environment(policy,release,d,*,required=False):
    name=real.PROJECT+"-app-1"
    if name not in resources.listed(d,"container"):
        h.need(not required,"Candidate app missing after no-start")
        return
    obj=resources.inspect(d,"container",name)
    wanted=real.compose_plan(policy,release)[0]["services"]["app"]["environment"]
    # Only the fixed, non-secret host/URL values are needed. Never print
    # environment arrays (they also hold administrator credentials).
    for key in ("MONGO_HOST","MQTT_URL"):
        actual=[entry[len(key)+1:] for entry in obj["Config"]["Env"] if entry.startswith(key+"=")]
        h.need(actual==[wanted[key]],"Candidate service discovery configuration differs")

def observed_release(d):
    names=resources.listed(d,"container")
    name=real.PROJECT+"-app-1"
    if name not in names:return LEGACY_RELEASE
    obj=resources.inspect(d,"container",name)
    for release in (LEGACY_RELEASE,APPROVED_RELEASE):
        if obj["Config"]["Image"]==release["images"]["app"]:return release
    h.need(False,"Unknown stopped app image; refuse transition")

def begin(root,d):
    s=decode(exact_file(root/m.STATE.name,0o600))
    h.need(s["release"]==LEGACY_RELEASE,"Existing candidate is not legacy release")
    m.validate_journal(s);m.retry_preview(s,d)
    plans=snapshots(s,exists(root/m.PUBLIC.name))
    h.need(all(current_bytes(root,k)==plans["old"][k] for k in FILES),"Legacy candidate metadata drift")
    resources.validate_stopped_candidate(s["old_policy"],LEGACY_RELEASE,d,root)
    return {"version":1,"phase":"planned","old_state":s,"public_present":plans["old"][m.PUBLIC.name] is not None,
            "hashes":hashes(plans),"provision_sha":provision_snapshot(root),
            "storage":container_snapshot(s["old_policy"],LEGACY_RELEASE,d,root)}

def verify_transition(j,root,d):
    h.need(type(j)is dict and set(j)=={"version","phase","old_state","public_present","hashes","provision_sha","storage"}
           and j["version"]==1 and type(j["public_present"]) is bool
           and j["phase"] in ("planned","forward","rollback","completed","restored"),"Invalid DNS transition journal")
    s=j["old_state"];verify_host(s,d)
    plans=snapshots(s,j["public_present"])
    h.need(hashes(plans)==j["hashes"],"Transition metadata hashes differ")
    for name in FILES:
        h.need(current_bytes(root,name) in (plans["old"][name],plans["new"][name]),"Mixed candidate contains unknown metadata")
    h.need(provision_snapshot(root)==j["provision_sha"],"Provisioned material changed during transition")
    r=observed_release(d)
    resources.validate_stopped_resources(s["old_policy"],r,d,root)
    verify_app_environment(s["old_policy"],r,d)
    h.need(container_snapshot(s["old_policy"],r,d,root)==j["storage"],"Persistent service identity or mounts changed")
    return plans

def settle(j,root,d,rollback=False):
    plans=verify_transition(j,root,d)
    key="old" if rollback else "new"
    release=LEGACY_RELEASE if rollback else APPROVED_RELEASE
    state={**j["old_state"],"release":release}
    h.need(j["phase"] in ("planned","forward","rollback","completed","restored"),"Invalid transition phase")
    # Pull by immutable digest only; never touch dependency images or services.
    d.run(["pull",release["images"]["app"]],600)
    prep.verify_image(d,release)
    verify_transition(j,root,d)
    j={**j,"phase":"rollback" if rollback else "forward"}
    atomic_write(root/TRANSITION.name,model.data(j))
    # Compose file is the only file Docker consumes. Persist the exact new
    # plan then reconcile app alone, without starting or renewing volumes.
    atomic_write(root/prep.COMPOSE,plans[key][prep.COMPOSE])
    d.run(prep.compose_cmd(root)+["up","--no-start","--no-deps","--no-build","--pull","never","app"],360)
    resources.validate_stopped_resources(state["old_policy"],release,d,root)
    verify_app_environment(state["old_policy"],release,d,required=True)
    h.need(container_snapshot(state["old_policy"],release,d,root)==j["storage"],"Persistent service identity or mounts changed")
    for name in (prep.STATE,m.PUBLIC.name,m.STATE.name):
        if plans[key][name] is not None:atomic_write(root/name,plans[key][name])
    h.need(all(current_bytes(root,k)==plans[key][k] for k in FILES),"Transition metadata did not settle")
    h.need(provision_snapshot(root)==j["provision_sha"],"Provisioned material changed")
    m.validate_journal(state);m.retry_preview(state,d)
    atomic_write(root/TRANSITION.name,model.data({**j,"phase":"restored" if rollback else "completed"}))
    print("STOPPED CANDIDATE UPGRADE "+("ROLLED BACK" if rollback else "PASS")+"; demo and profile unchanged.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apply",action="store_true")
    p.add_argument("--rollback",action="store_true")
    a=p.parse_args()
    try:
        h.need(os.geteuid()==0 and (b.STATE/"lock").is_file(),"Existing root administrator lock required")
        h.need(not a.rollback or exists(TRANSITION),"Rollback requires transition journal")
        os.umask(0o077)
        with operation_lock(False):
            d=Docker(config_dir=str(b.ROOT/"registry"))
            if exists(TRANSITION):
                j=decode(exact_file(TRANSITION,0o600))
                verify_transition(j,ROOT,d)
            else:
                j=begin(ROOT,d)
            if not a.apply:
                print("DRY RUN PASS: exact stopped candidate transition; no workload or metadata changed.");return
            if not exists(TRANSITION):
                atomic_write(TRANSITION,model.data(j))
            settle(j,ROOT,d,a.rollback)
    except (h.Refused,Rejected,OSError,TypeError,KeyError,ValueError) as e:
        p.exit(1,"DNS candidate transition refused or failed; keep demo restored and review journal before retry.\n")

if __name__=="__main__":main()
