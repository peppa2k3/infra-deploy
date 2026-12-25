import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from infra_deploy.engine import Controller, Rejected, validate_compose
from test_protocol import SPEC, REL, REQ, REF

REF2 = REF[:-64]+"b"*64
REL2 = {"release":"2"*40,"images":{"web":REF2}}
REQ2 = {**REQ,**REL2}
ROLL = {"version":1,"app":"portal","environment":"staging","operation":"rollback"}
STAT = {**ROLL,"operation":"status"}


class FakeDocker:
    def __init__(self):
        self.commands = []
        self.fail_pull = False
        self.fail_up = 0
        self.resources = False
        self.dirty_config = {}
        self.applied = None

    def run(self, args, timeout):
        self.commands.append(args)
        if args[0] != "compose":
            return "existing-resource\n" if self.resources else ""
        envfile = Path(args[args.index("--env-file",args.index("--env-file")+1)+1])
        image = envfile.read_text().strip().split("=",1)[1]
        if "config" in args:
            return json.dumps({"services":{"web":{"image":image,"mem_limit":"256m","cpus":"0.5","pids_limit":128,
                                                 **self.dirty_config}}})
        if "pull" in args and self.fail_pull:
            raise Rejected("simulated pull failure")
        if "up" in args:
            if self.fail_up:
                self.fail_up -= 1
                raise Rejected("simulated up failure")
            self.applied = image
        return ""


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        c = self.root/"apps"/"portal"/"staging"
        c.mkdir(parents=True)
        (c/"manifest.json").write_text(json.dumps(SPEC))
        (c/"compose.yml").write_text("services: {}\n")
        (c/"runtime.env").write_text("")
        (c/"runtime.env").chmod(0o600)
        self.state = self.root/"state"
        self.state.mkdir(mode=0o700)
        self.docker = FakeDocker()
        self.probes = 0
        self.fail_probe = 0
        self.ctrl = Controller("portal","staging",self.root/"apps",self.state,self.docker,
                               self.probe,uid=os.getuid())

    def probe(self,*_args):
        self.probes += 1
        if self.fail_probe:
            self.fail_probe -= 1
            raise Rejected("simulated health failure")

    def test_deploy_rollback_and_status(self):
        self.assertEqual(self.ctrl.handle(REQ)["current"],REL)
        self.assertEqual(self.ctrl.handle(REQ2)["previous"],REL)
        self.assertEqual(self.docker.applied,REF2)
        self.assertEqual(self.ctrl.handle(ROLL)["current"],REL)
        self.assertEqual(self.docker.applied,REF)
        self.assertEqual(self.ctrl.handle(STAT)["previous"],REL2)

    def test_idempotent_and_conflicting_sha(self):
        self.ctrl.handle(REQ)
        self.ctrl.handle(REQ)
        self.assertIsNone(self.ctrl.handle(STAT)["previous"])
        with self.assertRaises(Rejected):
            self.ctrl.handle({**REQ2,"release":REL["release"]})
        self.assertEqual(self.ctrl.handle(STAT)["current"],REL)

    def test_pull_failure_unchanged(self):
        self.ctrl.handle(REQ)
        self.docker.fail_pull = True
        with self.assertRaises(Rejected):
            self.ctrl.handle(REQ2)
        self.assertEqual(self.ctrl.handle(STAT)["current"],REL)
        self.assertIsNone(self.ctrl.handle(STAT)["pending"])
        self.assertEqual(self.docker.applied,REF)

    def test_health_failure_rollback(self):
        self.ctrl.handle(REQ)
        self.fail_probe = 1
        with self.assertRaisesRegex(Rejected,"previous verified release restored"):
            self.ctrl.handle(REQ2)
        self.assertEqual(self.docker.applied,REF)
        self.assertIsNone(self.ctrl.handle(STAT)["pending"])

    def test_up_failure_rollback(self):
        self.ctrl.handle(REQ)
        self.docker.fail_up = 1
        with self.assertRaisesRegex(Rejected,"previous verified release restored"):
            self.ctrl.handle(REQ2)
        self.assertEqual(self.ctrl.handle(STAT)["current"],REL)

    def test_failed_recovery_keeps_pending(self):
        self.ctrl.handle(REQ)
        self.docker.fail_up = 2
        with self.assertRaisesRegex(Rejected,"recovery incomplete"):
            self.ctrl.handle(REQ2)
        self.assertEqual(self.ctrl.handle(STAT)["pending"],REL2)
        self.assertEqual(self.ctrl.handle(REQ2)["current"],REL2)

    def test_first_failure_stop_and_preserve_state(self):
        self.fail_probe = 1
        with self.assertRaisesRegex(Rejected,"recovery incomplete"):
            self.ctrl.handle(REQ)
        self.assertEqual(self.ctrl.handle(STAT)["pending"],REL)
        self.assertTrue(any("stop" in x for x in self.docker.commands))
        with self.assertRaises(Rejected):
            self.ctrl.handle(REQ)

    def test_project_collision(self):
        self.docker.resources = True
        with self.assertRaisesRegex(Rejected,"resources already exist"):
            self.ctrl.handle(REQ)

    def test_unsafe_compose_and_no_rollback(self):
        with self.assertRaises(Rejected):
            self.ctrl.handle(ROLL)
        self.docker.dirty_config = {"privileged":True}
        with self.assertRaises(Rejected):
            self.ctrl.handle(REQ)
        self.assertIsNone(self.ctrl.handle(STAT)["pending"])

    def test_concurrent_lock(self):
        with self.ctrl.locked():
            with self.assertRaisesRegex(Rejected,"in progress"):
                self.ctrl.handle(REQ)

    def test_low_disk_rollback_still_works(self):
        self.ctrl.handle(REQ)
        self.ctrl.handle(REQ2)
        with patch("infra_deploy.engine.shutil.disk_usage",return_value=type("Usage",(),{"free":1})()):
            self.assertEqual(self.ctrl.handle(ROLL)["current"], REL)
            with self.assertRaisesRegex(Rejected,"Insufficient free space"):
                self.ctrl.handle(REQ2)

    def test_permissions_and_symlinks(self):
        path = self.root/"apps"/"portal"/"staging"/"runtime.env"
        path.chmod(0o644)
        with self.assertRaises(Rejected):
            Controller("portal","staging",self.root/"apps",self.state,self.docker,uid=os.getuid())
        path.unlink()
        path.symlink_to("/dev/null")
        with self.assertRaises(Rejected):
            Controller("portal","staging",self.root/"apps",self.state,self.docker,uid=os.getuid())

    def test_policy_rejects_ports_binds_and_cross_volume(self):
        good = {"image":REF,"mem_limit":"256m","cpus":"0.5","pids_limit":128}
        for bad in ({"ports":[{"target":80,"published":"80","host_ip":"0.0.0.0"}]},
                    {"volumes":[{"type":"bind","source":"/var/run/docker.sock","target":"/socket"}]},
                    {"container_name":"shared"},{"build":{"context":"."}},{"mem_limit":None}):
            with self.subTest(bad=bad), self.assertRaises(Rejected):
                validate_compose({"services":{"web":{**good,**bad}}},SPEC,REL,"infra-portal-staging")
        with self.assertRaises(Rejected):
            validate_compose({"services":{"web":good},"volumes":{"data":{"name":"live_db"}}},SPEC,REL,"infra-portal-staging")
