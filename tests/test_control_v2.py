import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from infra_deploy.engine import Controller
from infra_deploy.protocol import Rejected, manifest, permitted_release
from control_v2.broker import Broker, rule_disjoint
from control_v2.model import binding, policy, render, wire, data, PG

BASE=Path(__file__).resolve().parents[1]
P=json.loads((BASE/"examples/control/policy.json").read_text())
P["owner_email"]="owner@example.test"
APP="staging-docs"
Q={"app":APP,"v":2,"env":"staging"}
E={**Q,"op":"enroll","repo":APP,"template":"web8080-v1"}
PROFILE={"v":2,"env":"staging","op":"enroll","app":"personal-profile","repo":"profile_personal","template":"profile-pg-v1"}
A={**Q,"op":"deploy","expected":None,"release":"a"*40,"images":{"web":"ghcr.io/peppa2k3/staging-docs@sha256:"+"1"*64}}
B={**A,"expected":A["release"],"release":"b"*40,"images":{"web":"ghcr.io/peppa2k3/staging-docs@sha256:"+"2"*64}}
ROLL={**Q,"op":"rollback","expected":B["release"],"to":A["release"]}

class FakeDocker:
    def __init__(self):
        self.labels={}
        self.names=[]
        self.label_conflict=False
        self.bad_up=0
        self.up=0
        self.available_network="traefik"
    def run(self,args,timeout):
        if args[0]=="info": return "/tmp"
        if ".State.Running" in str(args): return "true"
        if ".NetworkSettings.Networks" in str(args): return self.available_network
        if args[:2]==["network","inspect"]: return "bridge"
        if "--filter" in args: return "x" if self.label_conflict else ""
        if ".Names" in str(args) or ".Name}}" in str(args): return "\n".join(self.names)
        if args==["ps","-aq"]: return "\n".join(self.labels)
        if args[0]=="inspect": return json.dumps(self.labels[args[-1]])
        if args[0]=="compose":
            envfile=Path(args[args.index("--env-file",args.index("--env-file")+1)+1])
            refs=dict(line.split("=",1) for line in envfile.read_text().splitlines())
            if "config" in args:
                return json.dumps({"services":{"web":{"image":refs["DEPLOY_IMAGE_WEB"],"mem_limit":201326592,"cpus":0.25,"pids_limit":128}}})
            if "up" in args:
                self.up+=1
                if self.bad_up:
                    self.bad_up-=1
                    raise Rejected("Simulated service not ready")
            return ""
        raise AssertionError(args)


class BrokerTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        self.root=Path(td.name)/"etc"; self.state=Path(td.name)/"state"
        for d in (self.root,self.root/"apps",self.state,self.state/"releases"):
            d.mkdir(mode=0o700)
        p=self.root/"policy.json"; p.write_bytes(data(P)); p.chmod(0o600)
        self.d=FakeDocker()
        self.b=Broker(self.root,self.state,self.d,os.getuid(),lambda:8192,legacy=())
        def ctl(b):
            return Controller(b["app"],"staging",self.b.apps,self.b.releases,self.d,lambda *_:None,uid=os.getuid())
        self.b.controller=ctl
        self.addCleanup(patch.stopall)
        patch("control_v2.broker.shutil.disk_usage",return_value=type("Disk",(),{"free":16*1024**3})()).start()
    def test_policy_strict(self):
        for delta in ({"max_apps":True},{"cpu_millis":9000},{"staging_zone":"other.test"},{"repo_prefix":"../"},{"foo":1}):
            with self.subTest(delta=delta),self.assertRaises(Rejected): policy({**P,**delta})
    def test_wire_rejects(self):
        for q in ({**E,"env":"production"},{**E,"v":True},{**E,"path":"/tmp"},{**E,"app":"../app"},
                  {**E,"op":"delete"},{**E,"app":"pilot"},{**A,"expected":"latest"},{**ROLL,"to":ROLL["expected"]}):
            with self.subTest(q=q),self.assertRaises(Rejected): wire(q)
    def test_alias_and_namespace(self):
        for app,repo,kind in (("personal-profile","other","profile-pg-v1"),("personal-profile","profile_personal","web8080-v1"),
                              ("docs","docs","web8080-v1"),("staging-docs","staging-other","web8080-v1")):
            with self.assertRaises(Rejected): binding(P,app,repo,kind)
        self.assertEqual(binding(P,"staging-docs","staging-docs","web8080-v1")["domain"],"staging-docs.staging.techreview.io.vn")
    def test_enroll_exact_repeat(self):
        self.assertTrue(self.b.handle(E)["changed"])
        self.assertFalse(self.b.handle(E)["changed"])
        with self.assertRaises(Rejected): self.b.handle({**E,"template":"profile-pg-v1"})
    def test_secrets_not_returned_or_overwritten(self):
        result=self.b.handle(PROFILE)
        runtime=self.b.apps/"personal-profile/staging/runtime.env"
        raw=runtime.read_bytes()
        self.assertEqual(runtime.stat().st_mode&0o777,0o600)
        self.assertEqual(len(raw.splitlines()),4)
        self.b.handle(PROFILE); self.assertEqual(raw,runtime.read_bytes())
        outputs=json.dumps(result).encode()+ (self.state/"audit.jsonl").read_bytes()
        for line in raw.splitlines(): self.assertNotIn(line.split(b"=",1)[1],outputs)
    def test_secret_drift_preserves_enrollment(self):
        self.b.handle(PROFILE); p=self.b.apps/"personal-profile/staging/runtime.env"
        lines=p.read_text().splitlines(); lines[0]="DB_ADMIN_PASSWORD="+"a"*64; p.write_text("\n".join(lines)+"\n")
        with self.assertRaisesRegex(Rejected,"Runtime drift"): self.b.handle(PROFILE)

    def test_drift_fail_closed(self):
        self.b.handle(E); p=self.b.apps/APP/"staging/compose.yml"; p.write_bytes(b"{}")
        with self.assertRaisesRegex(Rejected,"drift"): self.b.handle({**Q,"op":"status"})
    def test_refuses_cross_project_resources(self):
        for name in ("infra-staging-docs-staging_data","infra-staging-docs-staging-web-1"):
            self.d.names=[name]
            with self.assertRaisesRegex(Rejected,"name collision"): self.b.handle(E)
        self.d.names=[]; self.d.label_conflict=True
        with self.assertRaisesRegex(Rejected,"resources"): self.b.handle(E)
    def test_routes_before_enroll_and_before_deploy(self):
        app_domain=APP+".staging.techreview.io.vn"
        self.d.labels["other"]={"traefik.http.routers.other.rule":f"Host(\x60{app_domain}\x60)"}
        with self.assertRaisesRegex(Rejected,"overlaps"): self.b.handle(E)
        self.d.labels["other"]={"traefik.http.routers.other.rule":
            'Host(\x60techreview.io.vn\x60) && (PathPrefix(\x60/api/\x60) || PathPrefix(\x60/uploads/\x60) || PathPrefix(\x60/socket.io/\x60))'}
        self.b.handle(E)
        self.d.labels["other"]={"traefik.http.routers.other.rule":"PathPrefix(\x60/\x60)"}
        with self.assertRaisesRegex(Rejected,"ambiguous"): self.b.handle(A)
    def test_quota_and_memory(self):
        self.b.handle(E); self.b.handle(PROFILE)
        with self.assertRaisesRegex(Rejected,"quota"): self.b.handle({**E,"repo":"staging-third","app":"staging-third"})
        self.b.mem=lambda:100
        with self.assertRaisesRegex(Rejected,"RAM"): self.b.handle(A)
    def test_proxy_detached(self):
        self.d.available_network="other"
        with self.assertRaisesRegex(Rejected,"attached"): self.b.handle(E)
    def test_deploy_and_replay_cas(self):
        self.b.handle(E)
        self.assertEqual(self.b.handle(A)["status"],"healthy")
        self.assertEqual(self.b.handle(A)["result"],"already-current")
        self.assertEqual(self.d.up,1)
        with self.assertRaisesRegex(Rejected,"precondition"): self.b.handle({**B,"expected":None})
        self.b.handle(B)
        self.assertEqual(self.b.handle(ROLL)["current"]["release"],A["release"])
        self.assertEqual(self.b.handle(ROLL)["result"],"already-rolled-back")
        self.assertEqual(self.d.up,3)
    def test_digest_policy(self):
        self.b.handle(E)
        for ref in ("ghcr.io/peppa2k3/staging-docs:latest","ghcr.io/other/staging-docs@sha256:"+"a"*64):
            with self.assertRaises(Rejected): self.b.handle({**A,"images":{"web":ref}})
    def test_first_failed_same_digest_recovery(self):
        self.b.handle(E); self.d.bad_up=1
        with self.assertRaisesRegex(Rejected,"recovery incomplete"): self.b.handle(A)
        with self.assertRaises(Rejected): self.b.handle({**B,"expected":None})
        self.assertEqual(self.b.handle(A)["status"],"healthy")
        self.assertIsNone(self.b.handle({**Q,"op":"status"})["pending"])
    def test_global_lock(self):
        with self.b.global_lock(),self.assertRaisesRegex(Rejected,"in progress"): self.b.handle(E)
    def test_legacy_target(self):
        path=self.root/"v1"; (path/APP).mkdir(parents=True)
        self.b.legacy=(path,)
        with self.assertRaisesRegex(Rejected,"v1 target"): self.b.handle(E)


class TemplateTests(unittest.TestCase):
    def test_profile(self):
        c,m=render(P,binding(P,"personal-profile","profile_personal","profile-pg-v1"))
        manifest(m)
        expected=json.loads((BASE/"examples/control/profile.intent.example.json").read_bytes())[1]
        wire(expected); permitted_release({"release":expected["release"],"images":expected["images"]},m)
        self.assertEqual(m["static_images"],{"db":PG,"initdb":PG})
        self.assertEqual(m["health_url"],"https://profile.techreview.io.vn/health")
        s=c["services"]
        self.assertEqual(s["web"]["depends_on"]["migrate"]["condition"],"service_completed_successfully")
        self.assertEqual(s["migrate"]["depends_on"]["initdb"]["condition"],"service_completed_successfully")
        self.assertEqual(s["initdb"]["depends_on"]["db"]["condition"],"service_healthy")
        for name,svc in s.items():
            self.assertNotIn("ports",svc)
            self.assertTrue(all(k in svc for k in ("mem_limit","pids_limit","cpus")))
            if name!="web": self.assertNotIn("proxy",svc["networks"])
        self.assertNotIn("OWNER_PASSWORD",s["web"]["environment"])
        self.assertNotIn("DB_ADMIN_PASSWORD",json.dumps(s["web"]["environment"]))
    def test_exact_sudo_rule_display(self):
        from scripts.bootstrap_control import sole_sudo_rule
        prefix="    (root) NOPASSWD: /usr/local/sbin/infra-control-host"
        for suffix in (' ""',r' \"\"'):
            self.assertTrue(sole_sudo_rule(prefix+suffix))
        for suffix in ("", " *", ' ""\n    (ALL) ALL', ' "", /usr/bin/docker'):
            self.assertFalse(sole_sudo_rule(prefix+suffix))

    def test_rule_guard(self):
        self.assertTrue(rule_disjoint('Host("other.example") && PathPrefix(\x60/blog\x60)',"profile.example"))
        for s in ('Host("profile.example")','HostRegexp(\x60.*\x60)','!Host("other.example")',
                  'Host("a.example") || PathPrefix(\x60/\x60)'):
            self.assertFalse(rule_disjoint(s,"profile.example"))

    def test_grouped_host_rule_regression(self):
        name = "profile.techreview.io.vn"
        safe = (
            'Host(\x60techreview.io.vn\x60) && (PathPrefix(\x60/api/\x60) || PathPrefix(\x60/uploads/\x60) || PathPrefix(\x60/socket.io/\x60))',
            'Host(\x60dangngochai.io.vn\x60) && PathPrefix(\x60/api\x60)',
            '((Host("WWW.TECHREVIEW.IO.VN.")))',
            '(Path("/login") || PathPrefix("/api/")) && Host("outside.example")',
            '(Host("a.example") && Path("/")) || (Host("b.example") && PathPrefix("/x"))',
            'Host("a.example") || Host("b.example") && PathPrefix("/")',
            'Host("a.example") && (Path("/a") || (Host("b.example") && Path("/b")))',
            '\tHost ( "a.example" ) \t',
        )
        for rule in safe:
            with self.subTest(rule=rule):
                self.assertTrue(rule_disjoint(rule,name))
    def test_rule_guard_adversarial(self):
        name = "profile.techreview.io.vn"
        unsafe = (
            'Host("techreview.io.vn") || (PathPrefix("/api") || PathPrefix("/"))',
            'Host("techreview.io.vn") && PathPrefix("/api") || PathPrefix("/")',
            'Host("techreview.io.vn") || Host("PROFILE.TECHREVIEW.IO.VN.")',
            'Host("profile.techreview.io.vn") && (PathPrefix("/api/") || PathPrefix("/uploads/"))',
            'Host("a.example") && !Path("/admin")',
            'Host("a.example") && HostRegexp(\x60.*\x60)',
            'Host("a.example") && (PathPrefix("/x") || Unknown("/"))',
            'Host("a.example") && PathRegexp(".*")',
            'Host("a.example") && (PathPrefix("/x") || )',
            'Host("a.example") && (PathPrefix("/x")',
            'Host("a.example") && PathPrefix("/x"))',
            'Host("a.example") && PathPrefix()',
            'Host("a.example", "profile.techreview.io.vn")',
            'Host("a.example")PathPrefix("/x")',
            'Host("a.example") ||| Host("b.example")',
            'Host("a.example") && PathPrefix(\x60\\x60)\x60)',
            'Host("a.example") && PathPrefix("x")',
            'Host("a.example") && PathPrefix("/\\\\")',
            'Host("a..example")',
            'Host("a.example..")',
            'Host("a.example") # comment',
            'Host("a.example")\n',
            "",
            "(" * 33 + 'Host("a.example")' + ")" * 33,
            'Host("a.example")' + " " * 4096,
            " || ".join(['Host("a.example")'] * 65),
        )
        for rule in unsafe:
            with self.subTest(rule=rule[:80]):
                self.assertFalse(rule_disjoint(rule,name))

    def test_matcher_operators_inside_literal_cannot_be_parsed_as_code(self):
        self.assertFalse(rule_disjoint('PathPrefix(\x60/ || Host("a.example")\x60)',"profile.example"))
        self.assertFalse(rule_disjoint('Host(\x60a.example") || Host("profile.example\x60)',"profile.example"))

    def test_upgrade_bundle_digests(self):
        from scripts import upgrade_control_router as upgrade
        self.assertEqual(upgrade.FROM, "8bcb071706e1ae43aee9de941fa27c3efc3065bf")
        for rel, mode, old_hash in upgrade.FILES:
            with self.subTest(rel=rel):
                if rel == "control_v2/broker.py":
                    from scripts import upgrade_control_ecommerce as ecommerce_upgrade
                    self.assertEqual(upgrade.NEW_BROKER,ecommerce_upgrade.OLD_BROKER)
                    target = ecommerce_upgrade.NEW_BROKER
                else:
                    target = old_hash
                self.assertEqual(upgrade.sha((BASE/rel).read_bytes()), target)
                self.assertIn(mode, (0o644, 0o755))
