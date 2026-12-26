"""Serialized, bounded host operations. The remote client cannot invoke Docker or supply Compose."""
import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import time
from urllib.request import ProxyHandler, Request, build_opener
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import tempfile
from infra_deploy.engine import Controller, Docker, NoRedirect, safe_path, atomic_write
from infra_deploy.protocol import Rejected, require, decode, permitted_release, target
from .model import data, ENV
from .ecommerce import (policy, wire, binding, render, TYPES, SECRETS, KIND, ALIAS,
                        MIN_CPU_MILLIS, COMMERCE_STEADY, demo_available_required, live_credit)


def private_dir(path, uid):
    return safe_path(path,uid,directory=True,private=True)


def read_small(path, uid, n=32768):
    safe_path(path,uid,private=True)
    require(path.stat().st_size <= n,"Oversized host metadata")
    return path.read_bytes()


def available_mib():
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) // 1024
    raise Rejected("Cannot measure available memory")


# Conservative Traefik rule grammar: single literal Host/Path/PathPrefix,
# parentheses, && and ||. Unknown matchers, escaped strings, or malformed
# grammar always fail closed, even in a conjunct that otherwise proves a bound.
_RULE_TOKEN = re.compile(r'[ \t]*(?:(?P<op>&&|\|\||[()])|(?P<matcher>Host|PathPrefix|Path)(?![A-Za-z0-9_])|(?P<literal>\x60[^\x60\\\r\n]*\x60|"[^"\\\r\n]*"))')
_RULE_PATH = re.compile(r"/[A-Za-z0-9_~!$&'*+.,/:=@%\-]*")


def rule_disjoint(rule, domain):
    """Prove every accepted branch requires a different literal Host.

    AND is disjoint if either operand is disjoint; OR only if both are.
    Parse both sides before combining (no boolean short-circuit on syntax).
    This is deliberately a subset, not a general Traefik evaluator.
    """
    from .model import DOMAIN
    if type(rule) is not str or len(rule) > 4096:
        return False
    source = rule.strip(" \t")
    tokens, pos = [], 0
    while pos < len(source):
        m = _RULE_TOKEN.match(source, pos)
        if not m or len(tokens) >= 256:
            return False
        tokens.append((m.lastgroup, m[m.lastgroup]))
        pos = m.end()
    i = 0

    def peek():
        return tokens[i] if i < len(tokens) else (None, None)

    def take(kind, value=None):
        nonlocal i
        t = peek()
        if t[0] != kind or (value is not None and t[1] != value):
            raise ValueError("Unsupported rule grammar")
        i += 1
        return t[1]

    def atom(depth):
        if depth > 32:
            raise ValueError("Rule nesting limit")
        if peek() == ("op", "("):
            take("op", "(")
            result = expr(depth + 1)
            take("op", ")")
            return result
        name = take("matcher")
        take("op", "(")
        literal = take("literal")[1:-1]
        take("op", ")")
        if name == "Host":
            canonical = literal.lower().removesuffix(".")
            if not literal.isascii() or not re.fullmatch(DOMAIN, canonical):
                raise ValueError("Unsupported Host literal")
            return canonical != domain.lower().removesuffix(".")
        if not _RULE_PATH.fullmatch(literal):
            raise ValueError("Unsupported path literal")
        return False

    def conjunction(depth):
        result = atom(depth)
        while peek() == ("op", "&&"):
            take("op", "&&")
            right = atom(depth)
            result = result or right
        return result

    def expr(depth):
        result = conjunction(depth)
        while peek() == ("op", "||"):
            take("op", "||")
            right = conjunction(depth)
            result = result and right
        return result

    try:
        result = expr(0)
        return i == len(tokens) and result
    except ValueError:
        return False


class VerifiedController(Controller):
    def prepare(self, release, check_space=True):
        # Nonsecret fingerprint of the approved web image. Do not disclose private registry paths.
        self.route_mark=hashlib.sha256(release["images"]["web"].encode()).hexdigest()[:24]
        self.docker.env["INFRA_ROUTE_MARK"]=self.route_mark
        return super().prepare(release,check_space=check_space)

    def check_route(self,url,timeout):
        opener=build_opener(ProxyHandler({}),NoRedirect())
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            try:
                req=Request(url+"?infra_check="+secrets.token_hex(8),headers={"Cache-Control":"no-cache"})
                with opener.open(req,timeout=min(5,max(.1,deadline-time.monotonic()))) as response:
                    if 200<=response.status<=299 and response.headers.get("X-Infra-Staging-Revision")==self.route_mark:
                        return
            except (OSError,ValueError):
                pass
            time.sleep(min(2,max(0,deadline-time.monotonic())))
        raise Rejected("HTTPS route did not return a healthy response for the expected image")

def available_cpu_millis():
    return len(os.sched_getaffinity(0)) * 1000


class Broker:
    def __init__(self, root=Path("/etc/infra-control-v2"), state=Path("/var/lib/infra-control-v2"),
                 docker=None, uid=0, mem=available_mib, legacy=(Path("/etc/infra-deploy/apps"), Path("/var/lib/infra-deploy")), cpu=available_cpu_millis):
        self.uid, self.mem, self.legacy, self.cpu = uid, mem, legacy, cpu
        self.root, self.state = private_dir(root,uid), private_dir(state,uid)
        self.apps = private_dir(root/"apps",uid)
        self.releases = private_dir(state/"releases",uid)
        self.spec = policy(decode(read_small(root/"policy.json", uid)))
        self.docker = docker or Docker(config_dir=str(root/"registry"))

    @contextlib.contextmanager
    def global_lock(self):
        fd = os.open(self.state/"lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w") as stream:
            try:
                fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Rejected("Another control operation is in progress") from exc
            yield

    def audit(self, op, app, outcome, release=None):
        path = self.state/"audit.jsonl"
        if path.exists() or path.is_symlink():
            safe_path(path,self.uid,private=True)
            if path.stat().st_size >= 1024*1024:
                old = self.state/"audit.previous.jsonl"
                if old.exists() or old.is_symlink(): safe_path(old,self.uid,private=True)
                os.replace(path,old)
        record = {"at":datetime.now(timezone.utc).isoformat(),"op":op,"app":app,"result":outcome}
        if release: record["release"] = release
        fd = os.open(path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"ab") as f:
            f.write(data(record)); f.flush(); os.fsync(f.fileno())

    def enrolled(self, app):
        p = private_dir(self.apps/app,self.uid)
        b = decode(read_small(p/"binding.json",self.uid))
        require(type(b) is dict and set(b) == {"app","repo","domain","template"} and b["app"] == app,
                "Invalid enrollment metadata")
        require(binding(self.spec,app,b["repo"],b["template"]) == b, "Enrollment differs from current host policy")
        cfg = private_dir(p/ENV,self.uid)
        c,m = render(self.spec,b)
        for name,obj in (("compose.yml",c),("manifest.json",m)):
            require(read_small(cfg/name,self.uid) == data(obj), "Host template drift; operator review required")
        runtime = read_small(cfg/"runtime.env",self.uid,4096)
        require(read_small(cfg/"runtime.sha256",self.uid,128) == (hashlib.sha256(runtime).hexdigest()+"\n").encode(),
                "Runtime drift; operator review required")
        raw = runtime.decode("ascii")
        names = SECRETS[b["template"]]
        if names:
            fields = raw.splitlines()
            require(len(fields)==len(names) and all(re.fullmatch(name+"=[0-9a-f]{64}",line)
                    for name,line in zip(names,fields)), "Invalid runtime configuration")
        else:
            require(raw == "", "Unexpected web runtime data")
        return b

    def registered(self):
        result = []
        for child in self.apps.iterdir():
            # Crash residue contains no active enrollment; never adopt or remove automatically.
            require(not child.name.startswith("."),"Interrupted enrollment; operator review required")
            result.append(self.enrolled(child.name))
        return result

    def resources(self,b, cold):
        p = self.spec
        kind = b["template"]
        if kind == KIND:
            self.demo_resources(allow_own_credit=not cold)
        else:
            need = TYPES[kind][0] if cold else (384 if kind == "profile-pg-v1" else 128)
            if kind == "profile-pg-v1" and (self.apps/ALIAS).exists():
                # Protect the demo's full steady cap during a profile update.
                # The old profile template is untouched; additional live guard only.
                remaining = sum(COMMERCE_STEADY.values()) - live_credit(self.docker,ALIAS,COMMERCE_STEADY)
                need = TYPES[kind][0] + remaining
            require(self.mem() >= p["reserve_mib"] + need,"Insufficient available RAM with configured reserve")
        self.storage(b, pull_margin=kind == KIND)

    def demo_resources(self,allow_own_credit):
        require(self.cpu() >= MIN_CPU_MILLIS, "Ecommerce demo needs at least two available logical CPUs")
        required = demo_available_required(self.docker,self.spec["reserve_mib"],allow_own_credit)
        require(self.mem() >= required, "Insufficient available RAM for ecommerce demo and existing profile growth reserve")

    def storage(self,b,pull_margin=False):
        p = self.spec
        docker_root = self.docker.run(["info","--format","{{.DockerRootDir}}"],30).strip()
        require(docker_root.startswith("/") and Path(docker_root).is_dir(),"Cannot check Docker storage")
        require(min(shutil.disk_usage(x).free for x in (self.root,self.releases,Path(docker_root)))//(1024*1024) >= p["min_free_mib"] + (2048 if pull_margin else 0),
                "Insufficient free space on configuration/state/Docker storage")

    def check_routes(self,b,owned):
        p=self.spec["proxy"]
        require(self.docker.run(["inspect","--type","container","--format","{{.State.Running}}",p["container"]],30).strip()=="true",
                "Configured reverse proxy is not running")
        networks=self.docker.run(["inspect","--type","container","--format",
                                  "{{range $k,$v := .NetworkSettings.Networks}}{{println $k}}{{end}}",p["container"]],30)
        require(p["network"] in networks.split(),"Proxy is not attached to configured network")
        require(self.docker.run(["network","inspect",p["network"],"--format","{{.Driver}}"],30).strip()=="bridge",
                "Expected an existing bridge proxy network")
        project=target(b["app"],ENV); domain=b["domain"]
        for cid in self.docker.run(["ps","-aq"],30).split():
            labels=json.loads(self.docker.run(["inspect","--type","container","--format","{{json .Config.Labels}}",cid],30)) or {}
            if labels.get("com.docker.compose.project")==project:
                require(owned,"Existing project containers without managed release state")
                continue
            if str(labels.get("traefik.enable","")).lower()=="false": continue
            lower={k.lower():v for k,v in labels.items() if k.lower().startswith("traefik.http.")}
            reserved=("traefik.http.routers."+project+".","traefik.http.services."+project+".","traefik.http.middlewares."+project+".")
            require(not any(k.startswith(reserved) for k in lower),"Existing Traefik label uses the staging resource name")
            for k,v in lower.items():
                if not (k.startswith("traefik.http.routers.") and k.endswith(".rule")): continue
                ep=lower.get(k[:-5]+".entrypoints","")
                if ep and p["entrypoint"].lower() not in {x.strip().lower() for x in ep.split(",")}: continue
                require(rule_disjoint(v,domain),"Existing HTTPS router overlaps or is ambiguous; operator review required")

    def no_adoption(self,app):
        project=target(app,ENV)
        require(not any((x/app).exists() or (x/app).is_symlink() for x in self.legacy),"Existing v1 target; no adoption")
        for args in (["ps","-aq"],["volume","ls","-q"],["network","ls","-q"]):
            require(not self.docker.run([*args,"--filter",f"label=com.docker.compose.project={project}"],30).strip(),
                    "Existing Docker resources for staging target")
        for args in (["ps","-a","--format","{{.Names}}"],["volume","ls","--format","{{.Name}}"],["network","ls","--format","{{.Name}}"]):
            names=self.docker.run(args,30).splitlines()
            require(not any(n==project or n.startswith((project+"_",project+"-")) for n in names),"Unmanaged Docker name collision")

    def enroll(self,b):
        current=self.registered()
        for old in current:
            if old["app"]==b["app"]:
                require(old==b,"Cannot rebind an enrolled app")
                return {"enrolled":True,"changed":False,**old}
            require(old["repo"]!=b["repo"] and old["domain"]!=b["domain"],"Repository or domain already enrolled")
        combined=current+[b]; p=self.spec
        require(len(combined)<=p["max_apps"] and sum(TYPES[x["template"]][0] for x in combined)<=p["memory_mib"]
                and sum(TYPES[x["template"]][1] for x in combined)<=p["cpu_millis"],"Managed staging quota exceeded")
        app=b["app"]
        require(not (self.releases/app).exists() and not (self.releases/app).is_symlink(),"Unexpected release state")
        self.no_adoption(app); self.resources(b,True); self.check_routes(b,False)
        compose,manifest=render(p,b)
        runtime="".join(name+"="+secrets.token_hex(32)+"\n" for name in SECRETS[b["template"]])
        tmp=Path(tempfile.mkdtemp(prefix=".enroll-",dir=self.apps))
        try:
            cfg=tmp/ENV; cfg.mkdir(mode=0o700)
            for path,content in ((tmp/"binding.json",data(b)),(cfg/"compose.yml",data(compose)),
                                 (cfg/"manifest.json",data(manifest)),(cfg/"runtime.env",runtime.encode()),
                                 (cfg/"runtime.sha256",(hashlib.sha256(runtime.encode()).hexdigest()+"\n").encode())):
                atomic_write(path,content)
            os.rename(tmp,self.apps/app)
            fd=os.open(self.apps,os.O_RDONLY|os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
        finally:
            if tmp.is_dir(): shutil.rmtree(tmp)  # only broker-created, unpublished temp directory under global lock
        return {"enrolled":True,"changed":True,**b}

    def controller(self,b):
        ctl=VerifiedController(b["app"],ENV,self.apps,self.releases,docker=self.docker,uid=self.uid)
        ctl.probe=ctl.check_route
        if b["template"] == KIND:
            # Image pull may consume significant disk; re-check before services start.
            original_pull = ctl.pull
            def checked_pull():
                original_pull()
                self.storage(b)
            ctl.pull = checked_pull
            original_apply = ctl.apply
            def staged_apply():
                # Serialize startup phases: on redeploy, stop ONLY this managed app
                # before bootstrap. No simultaneous old API/web and one-shot jobs.
                ctl.compose(["stop"],timeout=120)
                self.demo_resources(allow_own_credit=False)
                self.storage(b)
                original_apply()
            ctl.apply = staged_apply
        return ctl

    def dispatch(self,r):
        app,op=r["app"],r["op"]
        if op=="enroll": return self.enroll(binding(self.spec,app,r["repo"],r["template"]))
        require((self.apps/app).is_dir(),"App not enrolled")
        b=self.enrolled(app); ctl=self.controller(b)
        query={"version":1,"app":app,"environment":ENV}
        state=ctl.handle({**query,"operation":"status"})
        if op=="status": return {**b,**state}
        cur=(state["current"] or {}).get("release")
        prev=(state["previous"] or {}).get("release")
        pending=state["pending"]
        if op=="deploy":
            release={"release":r["release"],"images":r["images"]}
            permitted_release(release,ctl.spec)
            if b["template"] == KIND:
                require(release["images"]["backend"] == release["images"]["bootstrap"], "Bootstrap image must equal backend digest")
            if pending is None and cur==r["release"]:
                require(state["current"]==release,"Known SHA has different images")
                # Safe replay does not mutate the host or claim fresh health.
                return {**state,"result":"already-current"}
            require(cur==r["expected"],"Current release differs from request precondition")
        else:
            if pending is None and cur==r["to"] and prev==r["expected"]:
                return {**state,"result":"already-rolled-back"}
            require(cur==r["expected"] and prev==r["to"],"Rollback precondition differs from managed state")
        require(not any((x/app).exists() for x in self.legacy),"Existing v1 target; operator review required")
        cold=cur is None and pending is None
        if cold: self.no_adoption(app)
        self.check_routes(b,not cold)
        if op=="deploy": self.resources(b,cur is None)
        if cur is None and pending is not None:
            require(op=="deploy" and pending==release,"Incomplete first release; retry same digest or review locally")
            # V1's first-failure journal is retained, never discarded. Resume only the exact recorded candidate.
            with ctl.locked():
                journal=ctl.load_state()
                require(journal["current"] is None and journal["pending"]==release,"Release state changed")
                ctl.prepare(release); ctl.pull()
                try: ctl.apply()
                except Exception:
                    ctl.compose(["stop"],timeout=120)
                    raise Rejected("First release not healthy; services stopped, data and journal retained")
                journal.update({"current":release,"previous":None,"pending":None}); ctl.save(journal)
                return {"project":ctl.project,"status":"healthy","current":release,"previous":None}
        msg={**query,"operation":op}
        if op=="deploy": msg.update(release)
        return ctl.handle(msg)

    def handle(self,payload):
        with self.global_lock():
            try: r=wire(payload)
            except (Rejected,ValueError,TypeError):
                self.audit("invalid","-","rejected"); raise
            op,app=r["op"],r["app"]
            self.audit(op,app,"start",r.get("release") or r.get("to"))
            try: result=self.dispatch(r)
            except Exception:
                self.audit(op,app,"failed"); raise
            self.audit(op,app,"ok")
            return result
