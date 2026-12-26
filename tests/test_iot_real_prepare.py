import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from scripts import prepare_iot_real as prep
from control_v2 import model
from infra_deploy.protocol import Rejected,decode
from test_iot_real_candidate import P,REL

class FakeDocker:
    def __init__(self, failure=None, wrong=False):
        self.calls=[]
        self.failure=failure
        self.wrong=wrong
        self.created=False

    def run(self,args,timeout):
        self.calls.append(args)
        if "up" in args:
            self.created=True
        if self.failure and self.failure in args:
            raise Rejected("fixture failure")
        if args[:2]==["image","inspect"]:
            return model.data([{"Os":"linux","Architecture":"amd64",
                "Config":{"Labels":{"org.opencontainers.image.revision":REL["release"],
                "org.opencontainers.image.source":"https://github.com/peppa2k3/iot-platform"},
                "User":"0" if self.wrong else "1000:1000",
                "Entrypoint":["node","/app/src/index.js","--serve-ui"]}}]).decode()
        if args[:2]==["ps","-aq"]:
            return "app\nmongo\nmosquitto\n" if self.created else ""
        if args[:2]==["network","inspect"]:
            return model.data([{"Name":prep.real.PROJECT+"_app","Internal":True,"Labels":{"com.docker.compose.project":prep.real.PROJECT}}]).decode()
        if args[0]=="inspect":
            service=args[1]
            image=prep.real.compose_plan(P,REL)[0]["services"][service]["image"]
            return model.data([{"Config":{"Image":image,"Labels":{
                "com.docker.compose.project":prep.real.PROJECT,
                "com.docker.compose.service":service,"traefik.enable":"false"}},
                "HostConfig":{"PortBindings":{},"Memory":prep.real.CAPS[service][0]*1024*1024,
                "NanoCpus":prep.real.CAPS[service][1]*1000000,"PidsLimit":prep.real.compose_plan(P,REL)[0]["services"][service]["pids_limit"],"Privileged":False},
                "NetworkSettings":{"Networks":{prep.real.PROJECT+"_app":{}}},
                "State":{"Running":True,"Health":{"Status":"healthy"}}}]).decode()
        return ""

class PrepareTests(unittest.TestCase):
    def fixture(self,docker):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        patcher=patch.object(prep.pre,"verify_provisioning")
        patcher.start();self.addCleanup(patcher.stop)
        reader=patch.object(prep,"exact_file",side_effect=lambda file,*_: file.read_bytes())
        reader.start();self.addCleanup(reader.stop)
        parents=patch.object(prep.h,"check_parents");parents.start();self.addCleanup(parents.stop)
        owner=patch.object(prep.h,"check_dir",return_value=True);owner.start();self.addCleanup(owner.stop)
        return root

    def test_prepare_is_private_and_stops_only_own_project(self):
        d=FakeDocker();root=self.fixture(d)
        prep.prepare_locked(P,REL,d,root)
        self.assertEqual(prep.read_candidate(P,root),REL)
        config=decode((root/prep.COMPOSE).read_bytes())
        self.assertEqual(set(config["networks"]),{"app"})
        self.assertTrue(all("ports" not in s and s["labels"]=={"traefik.enable":"false"} for s in config["services"].values()))
        prep.guarded_stop(P,d,root)
        self.assertEqual(decode((root/prep.STATE).read_bytes())["phase"],"stopped")
        self.assertEqual(d.calls[-1][-4:],["stop","app","mosquitto","mongo"])
        self.assertIn(prep.real.PROJECT,d.calls[-1])
        self.assertFalse(any("down" in x or "rm" in x for x in d.calls))

    def test_stage_starts_nothing_until_explicit_admission(self):
        d=FakeDocker();root=self.fixture(d)
        prep.stage_locked(P,REL,d,root)
        self.assertFalse(d.created)
        self.assertEqual(decode((root/prep.STATE).read_bytes())["phase"],"staged")
        prep.stage_locked(P,REL,d,root)
        self.assertFalse(d.created)
        self.assertEqual(sum("pull" in x for x in d.calls),1)
        prep.start_staged_locked(P,REL,d,root)
        self.assertTrue(d.created)
        self.assertEqual(prep.read_candidate(P,root),REL)
    def test_fail_closed_at_each_docker_stage(self):
        for failure in ("pull","inspect","up","exec"):
            with self.subTest(failure=failure):
                d=FakeDocker(failure);root=self.fixture(d)
                with self.assertRaises(Rejected):
                    prep.prepare_locked(P,REL,d,root)
                self.assertNotEqual(decode((root/prep.STATE).read_bytes())["phase"],"ready")
                self.assertFalse(any("down" in x or "rm" in x for x in d.calls))
                if failure in ("up","exec"): self.assertTrue(any("stop" in x for x in d.calls))

    def test_image_mismatch_never_starts(self):
        d=FakeDocker(wrong=True);root=self.fixture(d)
        with self.assertRaises(Exception):prep.prepare_locked(P,REL,d,root)
        self.assertFalse(any("up" in x for x in d.calls))

    def test_drift_refuses_stop_or_adopt(self):
        d=FakeDocker();root=self.fixture(d)
        prep.prepare_locked(P,REL,d,root)
        (root/prep.COMPOSE).write_text("{}")
        n=len(d.calls)
        with self.assertRaises(Exception):prep.guarded_stop(P,d,root)
        with self.assertRaises(Exception):prep.prepare_locked(P,REL,d,root)
        self.assertEqual(n,len(d.calls))
