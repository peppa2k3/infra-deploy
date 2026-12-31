#!/usr/bin/env python3
"""Deploy-owned release controller: two adopted Compose projects, no sudo."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
APPS = {
    "personal-profile": ("infra-personal-profile-staging", "profile.techreview.io.vn", "web",
                         {"web": "ghcr.io/peppa2k3/profile_personal/web", "migrate": "ghcr.io/peppa2k3/profile_personal/migrate"},
                         ("db", "initdb")),
    "iot-platform": ("infra-iot-platform-real-v1", "iot.techreview.io.vn", "app",
                     {"app": "ghcr.io/peppa2k3/iot-platform", "provisioner": "ghcr.io/peppa2k3/iot-platform"},
                     ("mongo", "mosquitto")),
}


class Refused(RuntimeError):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def data(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode()


def write(path, value):
    fd, tmp = tempfile.mkstemp(prefix=".release-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_private(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
         and not info.st_mode & 0o077 and info.st_size <= 1024*1024, "Unsafe deployment file")
    return path.read_bytes()


def private_dir(path):
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
         "Unsafe deployment directory")


def release_valid(app, release):
    need(type(release) is dict and set(release)=={"release","images"} and
         type(release["release"]) is str and re.fullmatch("[a-f0-9]{40}", release["release"]),
         "Invalid release SHA")
    expected = APPS[app][3]
    imgs = release["images"]
    need(type(imgs) is dict and set(imgs)==set(expected) and all(type(imgs[k]) is str and
         re.fullmatch(re.escape(v)+r"@sha256:[a-f0-9]{64}",imgs[k]) for k,v in expected.items()),
         "Invalid immutable images")
    return release


def canonical_mounts(mounts):
    # Docker inspect enumerates Mounts from an unordered internal map.
    # Keep every mount field, but compare independently of array order.
    need(mounts is None or isinstance(mounts,list),"Invalid mount metadata")
    return sorted((mounts or []), key=lambda m: json.dumps(m,sort_keys=True,separators=(",",":")))


def marker(image):
    return hashlib.sha256(image.encode()).hexdigest()[:24]


def run(args, timeout=120, extra=None):
    env={"PATH":"/usr/bin:/bin","HOME":str(Path.home()),"LANG":"C.UTF-8"}
    if extra:
        env.update(extra)
    try:
        return subprocess.run(["/usr/bin/docker",*args],env=env,check=True,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,text=True,timeout=timeout).stdout
    except (OSError,subprocess.SubprocessError) as exc:
        # Never print inspect/Compose environment or raw logs.
        raise Refused("Docker operation failed: "+args[0]+(" "+args[-1] if args[-1] in ("app","web","migrate","provisioner") else "")) from exc


class Managed:
    def __init__(self, app, root=ROOT):
        self.app=app
        self.project,self.domain,self.primary,self.roles,self.fixed=APPS[app]
        self.root=root/app
        private_dir(root);private_dir(self.root)
        self.state_path=self.root/"state.json"
        self.template=json.loads(read_private(self.root/"template.json"))
        self.fixed_image={k:self.template["services"][k]["image"] for k in self.fixed}
        self.runtime=self.root/"runtime.env"
        read_private(self.runtime)
        if app=="iot-platform":
            read_private(self.root/"v14.env")

    @contextlib.contextmanager
    def lock(self):
        fd=os.open(self.root/"lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            try:
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError as e:
                raise Refused("Another deployment in progress") from e
            yield

    def state(self):
        s=json.loads(read_private(self.state_path))
        need(type(s) is dict and set(s)=={"current","previous","pending"} and s["current"] is not None,"Invalid journal")
        for v in s.values():
            if v is not None:release_valid(self.app,v)
        return s

    def save(self,s):
        write(self.state_path,data(s))

    def inspect(self, role, fmt):
        return run(["inspect","--type","container","--format",fmt,self.project+"-"+role+"-1"],30).strip()

    def fixed_snapshot(self):
        result={}
        for role in self.fixed:
            need(self.inspect(role,"{{.Config.Image}}")==self.fixed_image[role],"Unexpected fixed service image")
            if role=="initdb":
                need(self.inspect(role,"{{.State.Status}}:{{.State.ExitCode}}")=="exited:0","Profile initdb not completed")
            else:
                need(self.inspect(role,"{{.State.Health.Status}}")=="healthy","Persistent service unhealthy")
            result[role]=(self.inspect(role,"{{.Id}}"),canonical_mounts(json.loads(self.inspect(role,"{{json .Mounts}}"))))
        return result

    def render(self,release):
        import copy
        release_valid(self.app,release)
        plan=copy.deepcopy(self.template)
        images=release["images"]
        for role,img in images.items():
            plan["services"][role]["image"]=img
        key=f"traefik.http.middlewares.{self.project}.headers.customresponseheaders.X-Infra-Staging-Revision"
        need(key in plan["services"][self.primary]["labels"],"Missing existing routing marker")
        plan["services"][self.primary]["labels"][key]=marker(images[self.primary])
        return plan

    def compose(self,args,timeout=120):
        prefix=["compose","--project-name",self.project,"--project-directory",str(self.root),
                "--file",str(self.root/"compose.json"),"--env-file",str(self.runtime)]
        if self.app=="iot-platform":
            prefix.extend(["--env-file",str(self.root/"v14.env")])
        return run(prefix+args,timeout)

    def prepare(self,release):
        plan=self.render(release)
        write(self.root/"compose.json",data(plan))
        rendered=json.loads(self.compose(["config","--format","json"]))
        expected={**self.fixed_image,**release["images"]}
        need(rendered.get("name")==self.project and set(rendered["services"])==set(expected)
             and all(rendered["services"][k]["image"]==v for k,v in expected.items()),"Rendered service identity differs")
        # Read only, never emit resolved credentials.

    def probe(self,release,timeout=120):
        deadline=time.monotonic()+timeout
        expected=marker(release["images"][self.primary])
        while time.monotonic()<deadline:
            try:
                req=Request("https://"+self.domain+"/health?release_check="+str(time.time_ns()),
                            headers={"Cache-Control":"no-cache"})
                with urlopen(req,timeout=5) as r:
                    health=json.loads(r.read(4096))
                    if r.status==200 and r.headers.get("X-Infra-Staging-Revision")==expected:
                        if self.app=="personal-profile" and health.get("ok") is True:return
                        if self.app=="iot-platform" and health=={"mongo":True,"mqtt":True,"credentials":True}:return
            except (OSError,ValueError):
                pass
            time.sleep(2)
        raise Refused("Public health marker did not match")

    def status(self,release):
        self.fixed_snapshot()
        for role,img in release["images"].items():
            need(self.inspect(role,"{{.Config.Image}}")==img,"Running release image differs")
            if role=="migrate":
                need(self.inspect(role,"{{.State.Status}}:{{.State.ExitCode}}")=="exited:0","Migration not complete")
            else:
                need(self.inspect(role,"{{.State.Health.Status}}")=="healthy","Application unhealthy")
        self.probe(release,20)

    def pull(self,release,previous):
        for role,img in release["images"].items():
            if img==previous["images"].get(role):continue
            run(["pull",img],600)
            revision=run(["image","inspect","--format",'{{index .Config.Labels "org.opencontainers.image.revision"}}',img],30).strip()
            need(revision==release["release"],"Image revision does not match release")

    def apply(self,release,fixed,previous):
        self.prepare(release)
        # Never restart database or MQTT broker; only mutable application services.
        up=["up","-d","--no-deps","--no-build","--pull","never"]
        if self.app=="personal-profile":
            self.compose(["stop","web"])
            self.compose(up+["--force-recreate","migrate"])
            deadline=time.monotonic()+240
            while True:
                code=self.inspect("migrate","{{.State.Status}}:{{.State.ExitCode}}")
                if code=="exited:0":break
                need(not code.startswith(("exited:","dead:")) and time.monotonic()<deadline,"Profile migration failed")
                time.sleep(2)
            print("PROFILE MIGRATION PASS",flush=True)
        elif release["images"]["provisioner"]!=previous["images"]["provisioner"]:
            self.compose(up+["--wait","--wait-timeout","240","provisioner"],300)
        self.compose(up+["--wait","--wait-timeout","240",self.primary],300)
        self.status(release)
        need(self.fixed_snapshot()==fixed,"Persistent service identity or mounts changed")

    def execute(self,request,bootstrap=False):
        with self.lock():
            state=self.state()
            cur=state["current"]
            if request["op"]=="status":
                need(state["pending"] is None,"Interrupted release; recovery needed")
                self.status(cur)
                if bootstrap:
                    self.prepare(cur)
                    # Exercise the actual CLI as deploy without recreating any container.
                    self.compose(["up","-d","--no-deps","--no-build","--pull","never","--no-recreate","--wait","--wait-timeout","60",self.primary],90)
                    self.status(cur)
                return {"app":self.app,"release":cur,"status":"healthy"}
            need(not bootstrap,"Bootstrap cannot deploy")
            if request["op"]=="recover":
                need(state["pending"] is not None and request["expected"]==cur["release"],"No matching interrupted release")
                new=state["pending"];fixed=self.fixed_snapshot()
                self.pull(new,cur)
                self.apply(new,fixed,cur)
                state.update(current=new,previous=cur,pending=None);self.save(state)
                return {"app":self.app,"release":new,"status":"recovered"}
            need(state["pending"] is None,"Interrupted release; explicit recover needed")
            need(request["expected"]==cur["release"],"Current release precondition differs")
            new=release_valid(self.app,request["candidate"])
            if new==cur:
                self.status(cur);return {"app":self.app,"release":cur,"status":"already-current"}
            need(new["release"]!=cur["release"],"Same revision with different digests")
            fixed=self.fixed_snapshot();self.status(cur)
            self.pull(new,cur)
            state["pending"]=new;self.save(state)
            try:
                self.apply(new,fixed,cur)
            except Exception as exc:
                # Forward-compatible database migrations only; never restore/delete database data.
                try:
                    self.apply(cur,fixed,new)
                    state["pending"]=None;self.save(state)
                except Exception:
                    raise Refused("Release failed; recovery incomplete, pending journal retained") from exc
                raise Refused("Release failed; previous application restored") from exc
            state.update(current=new,previous=cur,pending=None);self.save(state)
            return {"app":self.app,"release":new,"status":"healthy"}


def parse(raw):
    req=json.loads(raw)
    need(type(req) is dict and req.get("app") in APPS and req.get("op") in ("status","deploy","recover"),"Unsupported request")
    need(set(req)==({"op","app"} if req["op"]=="status" else {"op","app","expected"} if req["op"]=="recover" else {"op","app","expected","candidate"}),"Invalid request fields")
    return req


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--bootstrap-status",action="store_true")
    a=p.parse_args()
    need(os.getuid()!=0,"Run as deploy, never root")
    if not a.bootstrap_status:read_private(ROOT/"ready")
    raw=sys.stdin.read(32769);need(len(raw)<=32768,"Request too large")
    req=parse(raw)
    print(json.dumps(Managed(req["app"]).execute(req,a.bootstrap_status)),flush=True)


if __name__=="__main__":
    try:main()
    except (Refused,OSError,ValueError,KeyError,TypeError) as exc:
        print("Managed release refused: "+(str(exc) if isinstance(exc,Refused) else type(exc).__name__),file=sys.stderr)
        sys.exit(1)
