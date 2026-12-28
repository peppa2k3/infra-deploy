#!/usr/bin/env python3
"""One attempt, two fixed remote commands. No arguments or secrets from SSH."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import pwd
from pathlib import Path
import stat
import subprocess
import sys

sys.dont_write_bytecode=True
SRC=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SRC))
from scripts import bootstrap_pilot as h
from scripts.upgrade_control_router import exact_file
from infra_deploy.engine import atomic_write
from infra_deploy.protocol import decode
from control_v2.model import data
from control_v2.iot_v14_candidate import RELEASE as APPROVED_RELEASE

STATE=Path("/var/lib/infra-iot-v14-release")
ATTEMPT=STATE/"attempt.json"
LOCK=STATE/"lock"
MARK=STATE/"installation.json"
JOURNAL=Path("/etc/infra-control-v2/iot-real/v14-state.json")
FAILURE=JOURNAL.with_name("v14-last-failure.json")
ACCOUNT="infra-ci-iot-v14"
HOST=Path("/usr/local/sbin/infra-iot-v14-host")
KEY=Path("/usr/local/sbin/infra-iot-v14-key")
AUTH=Path("/var/lib")/ACCOUNT/".ssh/authorized_keys"
SUDO=Path("/etc/sudoers.d")/ACCOUNT
STEPS=("preview","apply","verify")
STEP_TIMEOUTS={"preview":180,"apply":3000,"verify":180}
PHASES=("planned","staged","stopped","initialized","private_starting","private_healthy","committed","public_starting","completed","rolling_back","rolled_back")
CATEGORIES=("Refused","Rejected","OSError","ValueError","KeyError","TypeError","RuntimeError","TimeoutError","KeyboardInterrupt","SSLError","ConnectionRefusedError","HTTPError","URLError","Other")
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root","LANG":"C.UTF-8"}

def exists(p):
    return p.exists() or p.is_symlink()

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

GRANT_CHECK="unverified"

def verify_grant():
    global GRANT_CHECK
    GRANT_CHECK="directories"
    h.check_parents(STATE);h.need(h.check_dir(STATE,private=True),"Unknown v1.4 authorization state")
    h.need(h.check_dir(SRC,private=True),"Missing pinned v1.4 code")
    GRANT_CHECK="account"
    user=pwd.getpwnam(ACCOUNT)
    h.need(0<user.pw_uid<1000 and user.pw_dir==str(AUTH.parent.parent) and user.pw_shell=="/bin/sh"
           and h.run(["/usr/bin/id","-Gn",ACCOUNT]).split()==[ACCOUNT],"Unexpected v1.4 account")
    state=h.run(["/usr/bin/passwd","-S",ACCOUNT]).split()
    h.need(len(state)>1 and state[1] in ("L","LK"),"Unexpected v1.4 password state")
    GRANT_CHECK="effective_sudo"
    rules=[]
    for line in h.run(["/usr/bin/sudo","-l","-U",ACCOUNT]).splitlines():
        line=line.strip()
        if not line.startswith("("):continue
        prefix="(root) NOPASSWD:"
        h.need(line.startswith(prefix),"Unexpected effective v1.4 sudo grant")
        rules.extend(x.strip() for x in line[len(prefix):].split(","))
    h.need(sorted(rules)==sorted([str(HOST)+" status",str(HOST)+" deploy"]),"Unexpected effective v1.4 sudo grant")
    GRANT_CHECK="marker"
    mark=decode(exact_file(MARK,0o600,4096))
    manifest=exact_file(SRC/"manifest.json",0o644,16384)
    h.need(type(mark)is dict and set(mark)=={"version","account","key_sha256","bundle_sha256"}
           and mark["version"]==1 and mark["account"]==ACCOUNT and mark["bundle_sha256"]==digest(manifest),"Grant marker drift")
    GRANT_CHECK="bundle"
    hashes=decode(manifest)
    h.need(type(hashes)is dict and "scripts/migrate_iot_v14.py" in hashes and "scripts/iot_v14_remote_release.py" in hashes,
           "Unknown v1.4 bundle")
    wrappers={"bin/infra-iot-v14-host":HOST,"bin/infra-iot-v14-key":KEY}
    names={k for k in hashes if k not in wrappers}
    expected_dirs={str(p) for name in names for p in Path(name).parents if str(p)!="."}
    files=set();dirs=set()
    for x in SRC.rglob("*"):
        info=x.lstat();rel=str(x.relative_to(SRC))
        if stat.S_ISDIR(info.st_mode):
            h.need(info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o700,"Unsafe installed bundle directory")
            dirs.add(rel)
        else:files.add(rel)
    h.need(files==names|{"manifest.json"} and dirs==expected_dirs,"Unknown installed bundle file")
    GRANT_CHECK="artifact_hash"
    for name,want in hashes.items():
        parts=Path(name).parts
        h.need(parts and parts[0] in ("bin","scripts","control_v2","infra_deploy")
               and not any(x in (".","..","/") for x in parts),"Invalid pinned bundle path")
        file=wrappers.get(name,SRC/name)
        h.need(digest(exact_file(file,0o755 if name in wrappers else 0o644,1024*1024))==want,"Pinned v1.4 artifact drift")
    verify_key_and_sudo(mark)
    GRANT_CHECK="verified"


def verify_key_and_sudo(mark):
    global GRANT_CHECK
    GRANT_CHECK="key"
    raw=exact_file(AUTH,0o644,4096);prefix=f'restrict,command="{KEY}" '.encode();suffix=f" {ACCOUNT}\n".encode()
    h.need(raw.startswith(prefix) and raw.endswith(suffix) and raw.count(b"\n")==1,"Grant key restriction drift")
    public_key=raw[len(prefix):-len(suffix)]
    h.need(h.public_key(public_key).encode()==public_key and digest(public_key)==mark["key_sha256"],"Grant key drift")
    GRANT_CHECK="sudo_file"
    h.need(exact_file(SUDO,0o440,4096)==f"{ACCOUNT} ALL=(root) NOPASSWD: {HOST} status, {HOST} deploy\n".encode(),"Grant sudo restriction drift")

def attempt():
    if not exists(ATTEMPT):return None
    raw=exact_file(ATTEMPT,0o600,4096);a=decode(raw)
    h.need(type(a)is dict and raw==data(a) and set(a)=={"version","release","step","outcome"}
           and a["version"]==1 and a["release"]==APPROVED_RELEASE["release"]
           and a["step"] in STEPS and a["outcome"] in ("running","failed","completed")
           and (a["outcome"]!="completed" or a["step"]=="verify"),"Unknown v1.4 one-shot attempt")
    return a

def record(step,outcome):
    a={"version":1,"release":APPROVED_RELEASE["release"],"step":step,"outcome":outcome}
    atomic_write(ATTEMPT,data(a))
    h.need(attempt()==a,"One-shot attempt not persisted")

@contextmanager
def deployment_lock():
    fd=os.open(LOCK,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        info=os.fstat(fd)
        h.need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,
               "Unsafe one-shot lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)

def run_fixed(step):
    args={"preview":(), "apply":("--apply",), "verify":("--status",)}
    path=SRC/"scripts/migrate_iot_v14.py"
    exact_file(path,0o644,1024*1024)
    proc=subprocess.run(["/usr/bin/python3","-I","-B",str(path),*args[step]],
                        cwd="/",env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,check=False,timeout=STEP_TIMEOUTS[step])
    h.need(proc.returncode==0,"Pinned migration step refused")

def diagnostic():
    """Disclose only pinned migration phase and historical allowlisted failure."""
    try:
        if not exists(JOURNAL):return None
        s=decode(exact_file(JOURNAL,0o600,32768))
        if type(s)is not dict or s.get("version")!=1 or s.get("release")!=APPROVED_RELEASE or s.get("phase") not in PHASES:
            return None
        out={"phase":s["phase"]}
        try:
            if exists(FAILURE):
                f=decode(exact_file(FAILURE,0o600,4096))
                if type(f)is dict and set(f)=={"version","phase","category"} and type(f["version"])is int and f["version"]==1 and f["phase"] in PHASES and f["category"] in CATEGORIES:
                    out["last_failure"]={"phase":f["phase"],"category":f["category"]}
        except BaseException:pass
        return out
    except BaseException:return None

def host_snapshot():
    # Migration's own --status performs host checks, not a remote shell or caller-provided args.
    run_fixed("verify")
    if not exists(JOURNAL):
        return {"release":APPROVED_RELEASE["release"],"phase":"not_started","health":"verified_predecessor"}
    s=decode(exact_file(JOURNAL,0o600,32768))
    h.need(type(s)is dict and s.get("version")==1 and s.get("release")==APPROVED_RELEASE
           and s.get("phase") in PHASES,"Unknown v1.4 migration state")
    return {"release":APPROVED_RELEASE["release"],"phase":s["phase"],
            "health":"healthy" if s["phase"]=="completed" else "unverified"}

def deploy():
    with deployment_lock():
        verify_grant()
        prior=attempt()
        snap=host_snapshot()
        if snap["phase"]=="completed":
            return {**snap,"result":"already_healthy","attempt":prior}
        h.need(prior is None and snap["phase"]=="not_started","Attempt exhausted or migration already started; local administrator required")
        # The single attempt is consumed BEFORE any preview/apply child process.
        step="preview";record(step,"running")
        try:
            for step in STEPS:
                record(step,"running")
                print(json.dumps({"step":step,"state":"running"},sort_keys=True),flush=True)
                if step=="verify":
                    snap=host_snapshot()
                    h.need(snap["phase"]=="completed" and snap["health"]=="healthy","Exact v1.4 health not verified")
                else:run_fixed(step)
            record("verify","completed")
            return {**snap,"result":"deployed","attempt":attempt()}
        except BaseException:
            record(step,"failed")
            raise

def main():
    if sys.argv[1:] not in (["status"],["deploy"]) or os.geteuid()!=0:
        print('{"result":"refused"}');return 2
    os.umask(0o077)
    try:
        verify_grant()
        if sys.argv[1]=="status":
            out={**host_snapshot(),"result":"status","attempt":attempt(),"migration_diagnostic":diagnostic()}
        else:out=deploy()
        print(json.dumps(out,sort_keys=True),flush=True);return 0
    except BaseException:
        # Never print child command output, credentials, exception text or traceback.
        try: prior=attempt()
        except BaseException: prior=None
        print(json.dumps({"result":"refused_or_failed","attempt":prior,"migration_diagnostic":diagnostic(),"grant_check":GRANT_CHECK},sort_keys=True),flush=True)
        return 1

if __name__=="__main__":raise SystemExit(main())
