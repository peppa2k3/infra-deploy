#!/usr/bin/env python3
"""Explicit host-admin enrollment of the existing CI key for the deploy account.

The deploy account already belongs to Docker's root-equivalent group.
No daemon, sudoers, firewall, other keys, or account groups are modified.
"""
import argparse
import fnmatch
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import stat
import subprocess
import sys

sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts import bootstrap_pilot as h, enroll_iot_remote as old

USER="deploy"
HOME=Path("/home/deploy")
MAX_KEYS=131072
COMMENT=b"infra-ci-control-universal-deploy"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8","HOME":"/root"}


def check_access(output,groups):
    h.check_ssh(output)
    config={}
    for line in output.splitlines():
        name,_,value=line.partition(" ")
        config.setdefault(name,[]).extend(value.split())
    h.need(config.get("forcecommand")==["none"],"Existing SSH forced command requires manual review")
    for name,values in (("allowusers",[USER]),("denyusers",[USER]),("allowgroups",groups),("denygroups",groups)):
        patterns=config.get(name,[])
        h.need(all(re.fullmatch(r"[A-Za-z0-9_.?*\[\]-]+",p) for p in patterns),
               "Host-qualified or ambiguous SSH access patterns require manual review")
        match=any(fnmatch.fnmatchcase(v,p) for p in patterns for v in values)
        if name.startswith("allow"):
            h.need(not patterns or match,"Existing SSH access does not allow the deploy account")
        else:h.need(not match,"Existing SSH access denies the deploy account")


def checked_identity():
    user=pwd.getpwnam(USER)
    h.need(user.pw_uid==1001 and user.pw_dir==str(HOME) and user.pw_shell in ("/bin/bash","/bin/sh"),
           "Unexpected existing deploy account")
    groups=h.run(["/usr/bin/id","-Gn",USER]).split()
    h.need("docker" in groups and not set(groups)&{"sudo","wheel","root","admin"},"Expected existing Docker-only deployment privileges")
    result=subprocess.run(["/usr/bin/sudo","-l","-U",USER],env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
    h.need(result.returncode!=0 and b"not allowed to run sudo" in result.stdout+result.stderr,
           "Cannot confirm absence of sudo grant for deploy")
    # Check common local and remote matching contexts without changing sshd.
    for address,host in (("127.0.0.1","localhost"),("198.51.100.2","ci.example.invalid")):
        output=h.run(["/usr/sbin/sshd","-T","-C",f"user={USER},host={host},addr={address}"])
        check_access(output,groups)
    h.check_parents(HOME)
    info=HOME.lstat()
    h.need(stat.S_ISDIR(info.st_mode) and info.st_uid==user.pw_uid and not info.st_mode&0o022,
           "Unsafe deployment home")
    return user


def merged_keys(raw,key):
    h.need(len(raw)<=MAX_KEYS and b"\0" not in raw and b"\r" not in raw,"Unsafe existing SSH key file")
    canonical=key.encode("ascii")
    h.need(h.public_key(canonical).encode()==canonical,"Noncanonical verified source key")
    blob=canonical.split()[1]
    expected=b"restrict "+canonical+b" "+COMMENT
    hits=[]
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith(b"#") or blob not in line:continue
        # Detect the same public key even under quoted or unrestricted options.
        try:tokens=shlex.split(line.decode("utf-8"),comments=False,posix=True)
        except (ValueError,UnicodeError):
            raise h.Refused("Cannot safely parse existing authorized_keys")
        if any(tokens[i]=="ssh-ed25519" and tokens[i+1]==blob.decode() for i in range(len(tokens)-1)):
            hits.append(line)
        elif blob in line:
            raise h.Refused("Ambiguous occurrence of the CI key; review manually")
    if hits:
        h.need(hits==[expected],"CI key already exists with different or duplicate restrictions; review manually")
        return raw,False
    addition=(b"" if not raw or raw.endswith(b"\n") else b"\n")+expected+b"\n"
    h.need(len(raw)+len(addition)<=MAX_KEYS,"Updated SSH key file would exceed its size bound")
    return raw+addition,True


def inspect_key_file(fd,user):
    try:src=os.open("authorized_keys",os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
    except FileNotFoundError:return b"",None
    with os.fdopen(src,"rb") as stream:
        info=os.fstat(stream.fileno())
        h.need(stat.S_ISREG(info.st_mode) and info.st_uid==user.pw_uid and info.st_nlink==1
               and not info.st_mode&0o022 and info.st_size<=MAX_KEYS,"Unsafe existing deploy authorized_keys")
        raw=stream.read(MAX_KEYS+1)
        h.need(len(raw)<=MAX_KEYS,"Oversized key file")
        return raw,(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def checked_ssh_dir(fd,user):
    info=os.fstat(fd)
    h.need(stat.S_ISDIR(info.st_mode) and info.st_uid==user.pw_uid and not info.st_mode&0o022,
           "Unsafe existing .ssh directory")


def install_key(home_fd,user,key,apply):
    try:fd=os.open(".ssh",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=home_fd)
    except FileNotFoundError:
        if not apply:
            merged_keys(b"",key)
            return True
        os.mkdir(".ssh",0o700,dir_fd=home_fd)
        fd=os.open(".ssh",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=home_fd)
        os.fchown(fd,user.pw_uid,user.pw_gid)
        os.fchmod(fd,0o700)
        os.fsync(home_fd)
    try:
        checked_ssh_dir(fd,user)
        raw,identity=inspect_key_file(fd,user)
        merged,changed=merged_keys(raw,key)
        if not changed or not apply:return changed
        temp=".ci-key-"+secrets.token_hex(12)
        flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW
        out=os.open(temp,flags,0o600,dir_fd=fd)
        try:
            with os.fdopen(out,"wb") as stream:
                stream.write(merged);stream.flush()
                os.fchown(stream.fileno(),user.pw_uid,user.pw_gid)
                os.fchmod(stream.fileno(),0o600);os.fsync(stream.fileno())
            current,current_id=inspect_key_file(fd,user)
            h.need(current==raw and current_id==identity,"Existing key file changed during enrollment; retry")
            if identity is None:
                os.link(temp,"authorized_keys",src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
                os.unlink(temp,dir_fd=fd)
            else:
                os.replace(temp,"authorized_keys",src_dir_fd=fd,dst_dir_fd=fd)
            os.fsync(fd)
            actual,now=inspect_key_file(fd,user)
            h.need(actual==merged and stat.S_IMODE(now[2])==0o600 and now[3]==user.pw_uid,
                   "Updated key file verification failed")
        finally:
            try:os.unlink(temp,dir_fd=fd)
            except FileNotFoundError:pass
        return True
    finally:os.close(fd)


def enroll(apply,approved=False):
    h.need(os.geteuid()==0 and (not apply or approved),"Root administrator and explicit Docker root-equivalent approval required")
    os.umask(0o077)
    user=checked_identity()
    key=old.read_control_public_key()
    # Reopen the final home directory with no-follow; all subsequent operations
    # are relative to verified directory handles, not interpolated shell paths.
    fd=os.open(HOME,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        h.need(info.st_uid==user.pw_uid and not info.st_mode&0o022,"Deployment home changed")
        change=install_key(fd,user,key,apply)
    finally:os.close(fd)
    print("PLAN: existing deploy user with Docker root-equivalent access; CI key restricted from PTY/forwarding/user-rc; arbitrary remote command allowed as deploy.")
    if not apply:print("DRY RUN PASS: key will be appended." if change else "DRY RUN PASS: exact key already enrolled.")
    else:print("ENROLLMENT PASS: universal deploy key appended." if change else "ALREADY ENROLLED: exact key preserved.")
    print("No sudo, SSH daemon, firewall, existing grants, or workload changes.")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apply",action="store_true")
    p.add_argument("--approve-docker-root-equivalent",action="store_true")
    args=p.parse_args()
    try:enroll(args.apply,args.approve_docker_root_equivalent)
    except (h.Refused,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
        p.exit(1,"Enrollment refused: "+(str(e) if isinstance(e,h.Refused) else "unsafe or unexpected host state; review locally")+"\n")

if __name__=="__main__":main()
