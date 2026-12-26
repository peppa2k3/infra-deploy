#!/usr/bin/env python3
"""One-time isolated staging control installation. Default dry-run; never enrolls or starts an app."""
import argparse
import hashlib
import os
from pathlib import Path
import pwd
import socket
import sys
import tempfile
sys.dont_write_bytecode=True
SRC=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SRC))
from scripts import bootstrap_pilot as h
from control_v2.model import data
from control_v2.ecommerce import policy
from infra_deploy.protocol import decode, Rejected

USER="infra-ci-control"
HOME=Path("/var/lib")/USER
ROOT=Path("/etc/infra-control-v2")
STATE=Path("/var/lib/infra-control-v2")
LIB=Path("/usr/local/lib/infra-control-v2")
SUDO=Path("/etc/sudoers.d")/USER
MARK=ROOT/"installation.json"


def read_file(path,limit):
    with path.open("rb") as f: b=f.read(limit+1)
    h.need(len(b)<=limit,"Input too large")
    return b


def check_user():
    try: p=pwd.getpwnam(USER)
    except KeyError: return False
    h.need(p.pw_uid!=0 and p.pw_dir==str(HOME) and p.pw_shell=="/bin/sh","Unexpected control user")
    h.need(h.run(["/usr/bin/id","-Gn",USER]).split()==[USER],"Control user must have only its own group")
    h.need(h.run(["/usr/bin/passwd","-S",USER]).split()[1] in ("L","LK"),"Control user password must be locked")
    return True


def sole_sudo_rule(output):
    # sudo 1.9 escapes empty argv quotes in list mode. Never accept a bare
    # command path here: that sudoers form permits arbitrary arguments.
    lines=[x.strip() for x in output.splitlines() if x.lstrip().startswith("(")]
    expected='(root) NOPASSWD: /usr/local/sbin/infra-control-host ""'
    return len(lines)==1 and lines[0].replace(r'\"\"','""')==expected


def install(p,key,apply):
    h.need(os.geteuid()==0,"Run with sudo from a reviewed, pinned admin checkout")
    h.need(not p["owner_email"].lower().endswith(".invalid"), "Set a real owner email on the host")
    marker=data({"v":2,"account":USER,"policy_sha256":hashlib.sha256(data(p)).hexdigest(),
                 "public_key_sha256":hashlib.sha256(key.encode()).hexdigest()})
    registered=h.verify_file(MARK,marker,0o600)
    dirs=[(ROOT,0o700),(ROOT/"apps",0o700),(ROOT/"registry",0o700),(STATE,0o700),(STATE/"releases",0o700),
          (LIB,0o755),(LIB/"control_v2",0o755),(LIB/"infra_deploy",0o755),(HOME,0o755),(HOME/".ssh",0o755)]
    for path,mode in dirs:
        h.check_parents(path); h.check_dir(path,private=mode==0o700)
    account=check_user()
    if not registered:
        # No enrollment marker, no takeover. ROOT may be a partial, empty dir if a prior run died before writing marker.
        h.need(not account and not any(x.exists() or x.is_symlink() for x in (HOME,STATE,LIB,SUDO)) and
               (not ROOT.exists() or not any(ROOT.iterdir())), "Existing control installation without matching marker")
    keyline=('restrict,command="/usr/local/sbin/infra-control-key" '+key+" "+USER+"\n").encode()
    sudoline=(USER+' ALL=(root) NOPASSWD: /usr/local/sbin/infra-control-host ""\n').encode()
    files={ROOT/"policy.json":(data(p),0o600),SUDO:(sudoline,0o440)}
    for rel in ("control_v2/__init__.py","control_v2/model.py","control_v2/broker.py","control_v2/serve.py","control_v2/ecommerce.py",
                "infra_deploy/__init__.py","infra_deploy/protocol.py","infra_deploy/engine.py"):
        files[LIB/rel]=((SRC/rel).read_bytes(),0o644)
    for n in ("infra-control-key","infra-control-host"):
        files[Path("/usr/local/sbin")/n]=((SRC/"bin"/n).read_bytes(),0o755)
    keypath=HOME/".ssh/authorized_keys"
    for path,(content,mode) in {**files,keypath:(keyline,0o644)}.items():
        present=h.verify_file(path,content,mode)
        h.need(registered or not present,"Refusing to adopt an existing control file")
    h.run(["/usr/bin/docker","compose","version"])
    proxy=p["proxy"]
    h.need(h.run(["/usr/bin/docker","inspect","--type","container","--format","{{.State.Running}}",proxy["container"]])=="true",
           "Configured Traefik container is not running")
    nets=h.run(["/usr/bin/docker","inspect","--type","container","--format",
                "{{range $k,$v := .NetworkSettings.Networks}}{{println $k}}{{end}}",proxy["container"]])
    h.need(proxy["network"] in nets.split(),"Configured Traefik network is not attached")
    h.need(h.run(["/usr/bin/docker","network","inspect",proxy["network"],"--format","{{.Driver}}"])=="bridge",
           "Expected bridge network")
    ssh=["/usr/sbin/sshd","-T","-C",f"user={USER},host={socket.gethostname()},addr=127.0.0.1"]
    def check_ssh():
        output=h.run(ssh); h.check_ssh(output)
        h.need("forcecommand none" in output.splitlines(),"Existing SSH ForceCommand needs manual review")
    check_ssh(); h.run(["/usr/sbin/visudo","-c"])
    with tempfile.NamedTemporaryFile(prefix="infra-control-sudo-",mode="wb") as f:
        f.write(sudoline); f.flush(); os.fchmod(f.fileno(),0o440)
        h.run(["/usr/sbin/visudo","-cf",f.name])
    print(f"PLAN: staging-only broker, {p['max_apps']} projects, {p['memory_mib']} MiB managed limits; no app/route/DNS/daemon changes.")
    if not apply:
        print("DRY RUN PASS; review the policy and rerun with --apply."); return
    # Safe exact retry; never overwrite files. Install authorized_keys last.
    h.ensure_dir(ROOT,0o700); h.install_file(MARK,marker,0o600)
    for path,mode in dirs: h.ensure_dir(path,mode)
    if not account:
        h.run(["/usr/sbin/useradd","--system","--user-group","--no-create-home","--home-dir",str(HOME),"--shell","/bin/sh",USER])
        h.need(check_user(),"Failed to create isolated user")
    for path,(content,mode) in files.items(): h.install_file(path,content,mode)
    h.run(["/usr/sbin/visudo","-c"]); check_ssh()
    h.need(sole_sudo_rule(h.run(["/usr/bin/sudo","-l","-U",USER])),
           "Unexpected effective sudo commands; refusing to install key")
    h.install_file(keypath,keyline,0o644)
    print("BOOTSTRAP PASS: set private control repo secrets once. No workload has been deployed.")


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--policy",required=True,type=Path)
    ap.add_argument("--public-key",required=True,type=Path)
    ap.add_argument("--apply",action="store_true")
    o=ap.parse_args()
    try: install(policy(decode(read_file(o.policy,32768))),h.public_key(read_file(o.public_key,4096)),o.apply)
    except (h.Refused,Rejected,OSError,ValueError,TypeError,KeyError) as e:
        ap.exit(1,"Bootstrap refused: "+str(e)+"\n")

if __name__=="__main__": main()
