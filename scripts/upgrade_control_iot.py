#!/usr/bin/env python3
"""Admin-only additive IoT alias; no catalog, broker, or quota changes."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC))
from scripts import bootstrap_pilot as h
from scripts import bootstrap_control as b
from scripts.upgrade_control_router import exact_file, installed_file, operation_lock, sha, FILES, NEW_BROKER as ROUTER_BROKER
from control_v2 import model as original
from control_v2.broker import Broker
from infra_deploy.protocol import decode, permitted_release, Rejected
from infra_deploy.engine import atomic_write, Docker

FROM = "ce023b8611c9ce2a115bf00d14ca1e207268800f"
PROFILE = {"personal-profile":{"repo":"profile_personal","template":"profile-pg-v1","domain":"profile.techreview.io.vn"}}


ALIAS = "iot-platform"
IOT = {"repo": "iot-platform", "template": "web8080-v1", "domain": "iot.techreview.io.vn"}


def policy_pair(raw):
    p = original.policy(decode(raw))
    h.need(raw == original.data(p), "Noncanonical installed policy")
    is_new = p["aliases"].get(ALIAS) == IOT
    old = {**p, "aliases": {k:v for k,v in p["aliases"].items() if k != ALIAS}} if is_new else p
    original.policy(old)
    h.need(old["owner"] == "peppa2k3" and old["zone"] == "techreview.io.vn"
           and old["aliases"] == PROFILE and old["memory_mib"] == 1536
           and old["cpu_millis"] == 2000 and old["max_apps"] == 2,
           "Not the exact existing profile-only staging policy")
    new = original.policy({**old, "aliases": {**old["aliases"], ALIAS:IOT}})
    h.need(not is_new or p == new, "Unexpected IoT policy fields")
    return old, new, is_new


def profile_snapshot(old, new):
    """Read only the specific owned profile and current journal; do not expose runtime secrets."""
    apps = b.ROOT / "apps"
    h.need(set(x.name for x in apps.iterdir()) == {"personal-profile"},
           "Expected only the enrolled profile. Review other targets before changing policy.")
    app = apps / "personal-profile"; cfg = app / "staging"; state = b.STATE/"releases/personal-profile/staging"
    for d in (app, cfg, state.parent, state):
        h.need(h.check_dir(d, private=True), "Missing owned profile configuration/state")
    bind = original.binding(old,"personal-profile","profile_personal","profile-pg-v1")
    compose, spec = original.render(old,bind)
    h.need(original.render(new,bind) == (compose,spec), "Profile template would change")
    expected = {app/"binding.json": original.data(bind), cfg/"compose.yml":original.data(compose),
                cfg/"manifest.json":original.data(spec)}
    for path, raw in expected.items():
        h.need(exact_file(path,0o600) == raw, "Existing profile configuration differs; refusing upgrade")
    env = exact_file(cfg/"runtime.env",0o600,4096)
    h.need(exact_file(cfg/"runtime.sha256",0o600,128) == (sha(env)+"\n").encode(), "Profile runtime drift")
    journal = decode(exact_file(state/"state.json",0o600))
    h.need(type(journal) is dict and set(journal) == {"current","previous","pending"}
           and journal["current"] is not None and journal["pending"] is None,
           "Profile must have a completed release and no pending operation")
    for entry in (journal["current"],journal["previous"]):
        if entry is not None:
            permitted_release(entry,spec)
    release_env = "".join(f'{spec["images"][k]["variable"]}={v}\n'
                          for k,v in sorted(journal["current"]["images"].items())).encode()
    h.need(exact_file(state/"release.env",0o600) == release_env, "Profile release environment drift")
    files = (*expected,cfg/"runtime.env",cfg/"runtime.sha256",state/"state.json",state/"release.env")
    return {path:sha(exact_file(path,0o600)) for path in files}


def verify():
    dirs=((b.ROOT,True),(b.ROOT/"apps",True),(b.ROOT/"registry",True),
          (b.STATE,True),(b.STATE/"releases",True),(b.LIB,False),
          (b.LIB/"control_v2",False),(b.LIB/"infra_deploy",False),(b.HOME,False),(b.HOME/".ssh",False))
    for path,private in dirs:
        h.check_parents(path)
        h.need(h.check_dir(path,private=private), f"Missing control directory: {path}")
    h.need(set(x.name for x in b.LIB.iterdir()) == {"control_v2","infra_deploy"}, "Unexpected installed library layout")
    for pkg in ("control_v2","infra_deploy"):
        expected = {Path(rel).name for rel,_,_ in FILES if rel.startswith(pkg+"/")}
        h.need(set(x.name for x in (b.LIB/pkg).iterdir()) == expected, f"Unexpected installed modules: {pkg}")
    h.need(b.check_user(),"Expected existing control account")
    old,new,is_new = policy_pair(exact_file(b.ROOT/"policy.json",0o600))
    keyline = exact_file(b.HOME/".ssh/authorized_keys",0o644,4096)
    prefix = b'restrict,command="/usr/local/sbin/infra-control-key" '
    suffix = b' infra-ci-control\n'
    h.need(keyline.startswith(prefix) and keyline.endswith(suffix),"Unexpected SSH key restriction")
    key = h.public_key(keyline[len(prefix):-len(suffix)])
    h.need(keyline == prefix + key.encode("ascii") + suffix,"Unexpected SSH key line")
    def marker(p):
        return original.data({"v":2,"account":b.USER,"policy_sha256":sha(original.data(p)),
                              "public_key_sha256":sha(key.encode("ascii"))})
    actual_marker = exact_file(b.MARK,0o600)
    h.need(actual_marker == marker(old) or (is_new and actual_marker == marker(new)),
           "Installation marker differs from exact old or new policy")
    sudo = exact_file(b.SUDO,0o440)
    h.need(sudo == b'infra-ci-control ALL=(root) NOPASSWD: /usr/local/sbin/infra-control-host ""\n',
           "Unexpected installed sudo rule")
    h.run(["/usr/sbin/visudo","-c"])
    h.need(b.sole_sudo_rule(h.run(["/usr/bin/sudo","-l","-U",b.USER])),"Unexpected effective sudo grants")
    for rel,mode,digest in FILES:
        target = ROUTER_BROKER if rel == "control_v2/broker.py" else digest
        h.need(sha(exact_file(installed_file(rel),mode)) == target, f"Installed file drift: {rel}")
        h.need(sha((SRC/rel).read_bytes()) == target, f"Upgrade source drift: {rel}")
    return old,new,is_new,actual_marker == marker(new),marker(new),profile_snapshot(old,new),sha(keyline),sha(sudo)


def preflight(p):
    broker = Broker(root=b.ROOT,state=b.STATE, docker=Docker(config_dir=str(b.ROOT/"registry")))
    broker.spec = p
    bind = original.binding(p,ALIAS,IOT["repo"],IOT["template"])
    current = broker.registered()
    combined = current+[bind]
    mem = sum(original.TYPES[x["template"]][0] for x in combined)
    cpu = sum(original.TYPES[x["template"]][1] for x in combined)
    h.need(len(combined)<=p["max_apps"] and mem<=p["memory_mib"] and cpu<=p["cpu_millis"],
           "Managed staging quota exceeded")
    h.need(len(os.sched_getaffinity(0))*1000 >= cpu, "Insufficient CPU capacity")
    memtotal = next(int(line.split()[1])//1024 for line in Path("/proc/meminfo").read_text().splitlines()
                    if line.startswith("MemTotal:"))
    # Reserve potential profile growth as well as the entire IoT container. No credit for unverified memory.
    need = p["reserve_mib"] + mem
    h.need(memtotal >= need and broker.mem() >= need,
           f"RAM cannot admit {need} MiB including existing profile growth and reserve")
    h.need(not (broker.releases/ALIAS).exists() and not (broker.releases/ALIAS).is_symlink(),
           "Unexpected IoT release state")
    broker.no_adoption(ALIAS)
    broker.resources(bind,True)
    broker.check_routes(bind,False)
    print(f"CAPACITY: {mem}/{p['memory_mib']} MiB managed, {cpu}/{p['cpu_millis']} mCPU; RAM available {broker.mem()}/{need} MiB; existing disk guard passed.")


def upgrade(apply):
    h.need(os.geteuid()==0,"Run from reviewed admin checkout with sudo")
    os.umask(0o077)
    verify()
    with operation_lock(apply):
        old,new,is_new,marker_new,new_marker,profile,key,sudo=verify()
        print(f"PLAN: add only {ALIAS} at {IOT['domain']} from {FROM}; quotas, profile, key, sudo and broker unchanged.")
        if is_new and marker_new:
            print("ALREADY UPDATED: reviewed IoT alias and installation marker present.")
            return
        preflight(new)
        if not apply:
            print("DRY RUN PASS. Re-run with --apply to add IoT alias only. No application is enrolled or deployed.")
            return
        # Broker accepts both canonical policies. If interrupted after this atomic write,
        # verify accepts ONLY the exact new policy with the exact old marker.
        if not is_new: atomic_write(b.ROOT/"policy.json",original.data(new))
        if not marker_new: atomic_write(b.MARK,new_marker)
        result=verify()
        h.need(result[2] and result[3] and result[5:] == (profile,key,sudo),
               "Post-upgrade verification failed; operator review required")
        print("UPGRADE PASS: IoT alias installed; profile and broker unchanged. No deployment performed.")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply",action="store_true")
    args=parser.parse_args()
    try: upgrade(args.apply)
    except (h.Refused,Rejected,OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
        parser.exit(1,"Upgrade refused: "+str(exc)+"\n")

if __name__=="__main__":
    main()
