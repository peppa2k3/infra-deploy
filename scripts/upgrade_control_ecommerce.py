#!/usr/bin/env python3
"""Admin-only additive staging alias/catalog upgrade; refuses capacity or existing-state drift."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC))
from scripts import bootstrap_pilot as h
from scripts import bootstrap_control as b
from scripts.upgrade_control_router import exact_file, installed_file, operation_lock, sha, FILES
from control_v2 import model as original
from control_v2 import ecommerce as shop
from infra_deploy.protocol import decode, permitted_release, Rejected
from infra_deploy.engine import atomic_write, Docker

FROM = "ce023b8611c9ce2a115bf00d14ca1e207268800f"
OLD_BROKER = "e8a31af4842a6bd79afa0c6c257130f90970ae6ea76ffa451664d5317800b54c"
NEW_BROKER = "0237ccc9dc2676e50218ef67389e5625ce4e78ab70b56aee4e8568440b3618c2"
NEW_MODULE = "2ee07e5c60144fd3e333359f615da73c4e85dede6ab6007993e5c347c108d3ad"
PROFILE = {"personal-profile":{"repo":"profile_personal","template":"profile-pg-v1","domain":"profile.techreview.io.vn"}}


def policy_pair(raw):
    p = decode(raw)
    h.need(raw == original.data(p), "Noncanonical installed policy")
    is_new = p["aliases"].get(shop.ALIAS) == shop.ECOMMERCE_BINDING
    old = ({**p, "aliases": {k:v for k,v in p["aliases"].items() if k != shop.ALIAS},
            "memory_mib":1536, "cpu_millis":2000} if is_new else p)
    original.policy(old)
    h.need(old["owner"] == "peppa2k3" and old["zone"] == "techreview.io.vn"
           and old["aliases"] == PROFILE and old["memory_mib"] == 1536
           and old["cpu_millis"] == 2000 and old["max_apps"] == 2,
           "Not the exact existing profile-only staging policy")
    new = {**old, "aliases": {**old["aliases"], shop.ALIAS:shop.ECOMMERCE_BINDING},
           "memory_mib":shop.ECOMMERCE_QUOTA[0], "cpu_millis":shop.ECOMMERCE_QUOTA[1]}
    shop.policy(new)
    h.need(not is_new or p == new, "Unexpected ecommerce policy fields")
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
    h.need(shop.render(new,bind) == (compose,spec), "Profile template would change")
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
    module = b.LIB/"control_v2/ecommerce.py"
    module_exists = module.exists() or module.is_symlink()
    for pkg in ("control_v2","infra_deploy"):
        expected = {Path(rel).name for rel,_,_ in FILES if rel.startswith(pkg+"/")}
        if pkg == "control_v2" and module_exists:
            expected.add("ecommerce.py")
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
    broker_new = False
    for rel,mode,digest in FILES:
        actual = sha(exact_file(installed_file(rel),mode))
        if rel == "control_v2/broker.py":
            h.need(actual in (OLD_BROKER,NEW_BROKER),"Installed broker differs from exact hotfix")
            target = NEW_BROKER
            broker_new = actual == NEW_BROKER
        else:
            h.need(actual == digest,f"Installed file drift: {rel}")
            target = digest
        h.need(sha((SRC/rel).read_bytes()) == target, f"Upgrade source drift: {rel}")
    h.need(sha((SRC/"control_v2/ecommerce.py").read_bytes()) == NEW_MODULE,"Catalog module source differs")
    if module_exists:
        h.need(sha(exact_file(module,0o644)) == NEW_MODULE,"Installed catalog module differs")
    h.need(not broker_new or module_exists,"Incomplete incompatible library installation")
    h.need(not is_new or broker_new,"Policy updated before compatible broker; review manually")
    return (old,new,is_new,actual_marker == marker(new),module_exists,broker_new,marker(new),
            profile_snapshot(old,new),sha(keyline),sha(sudo))


def preflight(p):
    # Existing profile steady-cap growth remains reserved; credit only verified
    # non-cache working memory already counted as used. No unverified RAM credit.
    # One-shot ecommerce stages are sequential, and restart stops own stack first.
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, _, val = line.partition(":")
        if name in ("MemTotal","MemAvailable"):
            mem[name] = int(val.split()[0]) // 1024
    cpus = len(os.sched_getaffinity(0))
    need_available = shop.demo_available_required(Docker(config_dir=str(b.ROOT/"registry")),p["reserve_mib"])
    need_total = p["memory_mib"] + p["reserve_mib"]
    root = h.run(["/usr/bin/docker","info","--format","{{.DockerRootDir}}"])
    h.need(root.startswith("/") and Path(root).is_dir(),"Cannot inspect Docker storage")
    free = min(shutil.disk_usage(x).free for x in (b.ROOT,b.STATE,Path(root))) // (1024*1024)
    print(f"CAPACITY: CPU {cpus*1000}/{shop.MIN_CPU_MILLIS} mCPU (combined steady cap 1700m, temporary peak policy 2200m), available RAM {mem.get('MemAvailable',0)}/{need_available} MiB, free disk {free}/{p['min_free_mib']+2048} MiB")
    h.need(cpus*1000 >= shop.MIN_CPU_MILLIS,"Ecommerce demo requires at least two logical CPUs")
    h.need(mem.get("MemTotal",0) >= need_total and mem.get("MemAvailable",0) >= need_available,
           "RAM cannot admit ecommerce phase peak, existing profile growth and reserve")
    h.need(free >= p["min_free_mib"]+2048,"Insufficient disk margin for images and existing data")


def write_module(rel,digest):
    content = (SRC/rel).read_bytes()
    h.need(sha(content) == digest,"Upgrade source changed")
    target = b.LIB/rel
    compile(content,str(target),"exec")
    fd,name=tempfile.mkstemp(prefix=".catalog-update-",dir=target.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(content); stream.flush(); os.fchmod(stream.fileno(),0o644); os.fsync(stream.fileno())
        os.replace(name,target)
        directory=os.open(target.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(name): os.unlink(name)


def upgrade(apply):
    h.need(os.geteuid()==0,"Run from reviewed admin checkout with sudo")
    os.umask(0o077)
    verify()
    with operation_lock(apply):
        old,new,is_new,marker_new,module_exists,broker_new,new_marker,profile,key,sudo=verify()
        print(f"PLAN: additive ecommerce alias + exact peak quota from {FROM}; preserve enrolled profile and all existing workloads.")
        if is_new and marker_new and broker_new and module_exists:
            print("ALREADY UPDATED: reviewed ecommerce policy and modules installed.")
            return
        preflight(new)
        if not apply:
            print("DRY RUN PASS. Re-run with --apply only if the disclosed capacity, DNS and policy were approved.")
            return
        # Safe ordering across crashes: old broker rejects new alias; the new module
        # is installed first. The new broker remains compatible with the old policy.
        if not module_exists: write_module("control_v2/ecommerce.py",NEW_MODULE)
        if not broker_new: write_module("control_v2/broker.py",NEW_BROKER)
        if not is_new: atomic_write(b.ROOT/"policy.json",original.data(new))
        if not marker_new: atomic_write(b.MARK,new_marker)
        result=verify()
        h.need(all(result[2:6]) and result[7:] == (profile,key,sudo),
               "Post-upgrade verification failed; operator review required")
        print("UPGRADE PASS: ecommerce alias/catalog added; profile files, release state, runtime, SSH key and sudo unchanged. No deployment performed.")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply",action="store_true")
    args=parser.parse_args()
    try: upgrade(args.apply)
    except (h.Refused,Rejected,OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
        parser.exit(1,"Upgrade refused: "+str(exc)+"\n")
if __name__=="__main__":
    main()
