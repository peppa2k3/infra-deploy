import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from infra_deploy.protocol import Rejected, manifest
from control_v2 import model as base
from control_v2 import ecommerce as eco
from control_v2.broker import Broker
from scripts import upgrade_control_ecommerce as upgrade
from test_control_v2 import FakeDocker, P, PROFILE

OLD = copy.deepcopy(P)
OLD["owner_email"] = "owner@example.test"
NEW = {**OLD, "aliases":{**OLD["aliases"],eco.ALIAS:eco.ECOMMERCE_BINDING},
       "memory_mib":eco.ECOMMERCE_QUOTA[0], "cpu_millis":eco.ECOMMERCE_QUOTA[1]}
APP={"app":"ecommerce","v":2,"env":"staging"}
ENROLL={**APP,"op":"enroll","repo":eco.REPO,"template":eco.KIND}
REF="ghcr.io/peppa2k3/seo-ecommerce-sales"
IMAGES={"web":REF+"/web@sha256:"+"1"*64,"backend":REF+"/backend@sha256:"+"2"*64,
        "bootstrap":REF+"/backend@sha256:"+"2"*64}


class EcommerceCatalogTests(unittest.TestCase):
    def test_policy_exact_alias_and_profile_bytes(self):
        self.assertEqual(eco.policy(OLD),OLD)
        self.assertEqual(eco.policy(NEW),NEW)
        b=base.binding(OLD,"personal-profile","profile_personal","profile-pg-v1")
        self.assertEqual(base.render(OLD,b),eco.render(NEW,b))
        self.assertEqual(upgrade.policy_pair(base.data(OLD)),(OLD,NEW,False))
        self.assertEqual(upgrade.policy_pair(base.data(NEW)),(OLD,NEW,True))
        for p in ({**NEW,"cpu_millis":9999},{**NEW,"memory_mib":3000},
                  {**NEW,"owner":"other"},{**NEW,"aliases":{**NEW["aliases"],"ecommerce":{**eco.ECOMMERCE_BINDING,"domain":"other.techreview.io.vn"}}}):
            with self.assertRaises(Rejected): eco.policy(p)
        for a,r,k in (("ecommerce","other",eco.KIND),("staging-any","staging-any",eco.KIND),
                      ("ecommerce",eco.REPO,"web8080-v1")):
            with self.assertRaises(Rejected): eco.binding(NEW,a,r,k)
        with self.assertRaises(Rejected): eco.binding(OLD,"ecommerce",eco.REPO,eco.KIND)

    def test_template_phase_peak_and_isolation(self):
        b=eco.binding(NEW,"ecommerce",eco.REPO,eco.KIND)
        c,m=eco.render(NEW,b); manifest(m)
        self.assertEqual(m["health_url"],"https://ecommerce.techreview.io.vn/health")
        self.assertEqual(m["images"]["backend"]["repository"],m["images"]["bootstrap"]["repository"])
        s=c["services"]
        self.assertEqual(s["db_init"]["depends_on"],{"mongo":{"condition":"service_healthy"}})
        self.assertEqual(s["bootstrap"]["depends_on"],{"db_init":{"condition":"service_completed_successfully"}})
        self.assertEqual(s["backend"]["depends_on"],{"bootstrap":{"condition":"service_completed_successfully"}})
        self.assertEqual(s["web"]["depends_on"],{"backend":{"condition":"service_healthy"}})
        for names in (("mongo","db_init"),("mongo","bootstrap"),("mongo","backend","web")):
            mem=sum(int(s[n]["mem_limit"][:-1]) for n in names)
            cpu=sum(round(s[n]["cpus"]*1000) for n in names)
            self.assertLessEqual(mem,eco.TYPES[eco.KIND][0]); self.assertLessEqual(cpu,eco.TYPES[eco.KIND][1])
        self.assertEqual(c["networks"]["app"],{"internal":True})
        self.assertEqual(set(c["volumes"]),{"mongo-data","mongo-config","uploads"})
        for name,service in s.items():
            self.assertNotIn("ports",service)
            self.assertTrue(all(k in service for k in ("mem_limit","cpus","pids_limit")))
            if name != "web": self.assertEqual(service["networks"],["app"])
            if name not in ("mongo","db_init"): self.assertNotIn("MONGO_ROOT_PASSWORD",json.dumps(service))
            if name != "bootstrap": self.assertNotIn("OWNER_PASSWORD",json.dumps(service))
        self.assertEqual(s["backend"]["environment"]["APP_STAGING_MODE"],"true")
        self.assertIn("replicaSet=rs0&authSource=shop",s["backend"]["environment"]["MONGODB_URI"])
        self.assertNotIn("SMTP_HOST",s["backend"]["environment"])
        self.assertNotIn("ANTHROPIC_API_KEY",s["backend"]["environment"])

    def test_live_credit_rounded_and_cap_checked(self):
        class D:
            def run(self,args,timeout):
                if args[0]=="ps": return "a"*12 if "label=com.docker.compose.service=web" in args else ""
                if args[0]=="inspect": return str(512*1024*1024)
                if args[0]=="stats": return "256.9MiB / 512MiB\n"
                raise AssertionError(args)
        self.assertEqual(eco.live_credit(D(),"personal-profile",eco.PROFILE_STEADY),248)
        self.assertEqual(eco.demo_available_required(D(),512),1216+832-248+512)

    def test_upgrade_pinned_bundle(self):
        root=Path(__file__).resolve().parents[1]
        self.assertEqual(upgrade.sha((root/"control_v2/broker.py").read_bytes()),upgrade.NEW_BROKER)
        self.assertEqual(upgrade.sha((root/"control_v2/ecommerce.py").read_bytes()),upgrade.NEW_MODULE)


class EcommerceBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)/"etc"; state=Path(self.temp.name)/"state"
        for x in (root,root/"apps",state,state/"releases"): x.mkdir(mode=0o700)
        p=root/"policy.json"; p.write_bytes(base.data(NEW)); p.chmod(0o600)
        self.d=FakeDocker(); self.b=Broker(root,state,self.d,os.getuid(),lambda:8192,legacy=(),cpu=lambda:2000)
        patcher=patch("control_v2.broker.shutil.disk_usage",return_value=type("Disk",(),{"free":16*1024**3})())
        patcher.start(); self.addCleanup(patcher.stop)

    def test_enroll_profile_then_shop_and_get_no_secrets(self):
        self.b.handle(PROFILE)
        out=self.b.handle(ENROLL)
        self.assertTrue(out["enrolled"])
        self.assertEqual(self.b.handle(ENROLL)["changed"],False)
        runtime=(self.b.apps/"ecommerce/staging/runtime.env").read_bytes()
        self.assertEqual(len(runtime.splitlines()),len(eco.SECRETS[eco.KIND]))
        self.assertEqual((self.b.apps/"ecommerce/staging/runtime.env").stat().st_mode&0o777,0o600)
        for row in runtime.splitlines(): self.assertNotIn(row.split(b"=",1)[1],json.dumps(out).encode())
        self.assertEqual(self.b.handle({**APP,"op":"status"})["current"],None)

    def test_demo_capacity_fails_closed(self):
        self.b.cpu=lambda:1000
        with self.assertRaisesRegex(Rejected,"two available logical CPUs"): self.b.handle(ENROLL)
        self.b.cpu=lambda:2000
        self.b.mem=lambda:1800
        with self.assertRaisesRegex(Rejected,"RAM"): self.b.handle(ENROLL)
        self.assertFalse((self.b.apps/"ecommerce").exists())

    def test_bootstrap_backend_digest_binding(self):
        self.b.handle(ENROLL)
        with self.assertRaisesRegex(Rejected,"must equal backend"):
            self.b.handle({**APP,"op":"deploy","expected":None,"release":"a"*40,
                           "images":{**IMAGES,"bootstrap":REF+"/backend@sha256:"+"f"*64}})
