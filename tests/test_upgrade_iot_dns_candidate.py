"""Isolated journal/transaction tests; never execute Docker."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from control_v2 import iot_real_release
# The compatibility parent module provides the exact old/new refs. Tests
# also run against the pre-transition clone using synthetic constants.
if not hasattr(iot_real_release,"LEGACY_RELEASE"):
    iot_real_release.LEGACY_RELEASE={"release":"a"*40,"images":{"app":"ghcr.io/peppa2k3/iot-platform@sha256:"+"b"*64}}
from scripts import upgrade_iot_dns_candidate as upgrade
from infra_deploy.protocol import decode,Rejected
from control_v2 import model

class FakeDocker:
    def __init__(self,failure=False):self.calls=[];self.failure=failure
    def run(self,args,seconds):
        self.calls.append(args)
        if "up" in args and self.failure:raise Rejected("synthetic failure")
        return ""

class Upgrade(unittest.TestCase):
    def test_success_and_interruption(self):
        for fail in (False,True):
            for rollback in (False,True):
                with self.subTest(fail=fail,rollback=rollback),tempfile.TemporaryDirectory() as tmp:
                    root=Path(tmp);d=FakeDocker(fail)
                    files=upgrade.FILES
                    plans={key:{name:(key+":"+name).encode() for name in files}
                           for key in ("old","new")}
                    j={"version":1,"phase":"planned","old_state":{"old_policy":{}},
                       "storage":{},"provision_sha":{}}
                    for name,value in plans["old"].items(): (root/name).write_bytes(value)
                    with patch.object(upgrade,"verify_transition",return_value=plans), \
                         patch.object(upgrade.prep,"verify_image"), \
                         patch.object(upgrade,"verify_app_environment"), \
                         patch.object(upgrade.resources,"validate_stopped_resources",create=True), \
                         patch.object(upgrade,"container_snapshot",return_value={}), \
                         patch.object(upgrade,"provision_snapshot",return_value={}), \
                         patch.object(upgrade,"current_bytes",side_effect=lambda r,n:(r/n).read_bytes()), \
                         patch.object(upgrade.m,"validate_journal"), \
                         patch.object(upgrade.m,"retry_preview"):
                        if fail:
                            with self.assertRaises(Rejected):upgrade.settle(j,root,d,rollback)
                            phase="rollback" if rollback else "forward"
                            self.assertEqual((root/upgrade.prep.STATE).read_bytes(),plans["old"][upgrade.prep.STATE])
                        else:
                            upgrade.settle(j,root,d,rollback)
                            phase="restored" if rollback else "completed"
                            key="old" if rollback else "new"
                            self.assertEqual({n:(root/n).read_bytes() for n in files},plans[key])
                        self.assertEqual(decode((root/upgrade.TRANSITION.name).read_bytes())["phase"],phase)
                        compose=d.calls[-1]
                        self.assertEqual(compose[-7:],["up","--no-start","--no-deps","--no-build","--pull","never","app"])
                        self.assertFalse(any("down" in c or "rm" in c or "-d" in c for c in d.calls))
    def test_verify_rejects_unknown_file(self):
        j={"version":1,"phase":"forward","old_state":{"old_policy":{}},
           "public_present":False,"hashes":{},"provision_sha":{},"storage":{}}
        plans={key:{name:(key+":"+name).encode() for name in upgrade.FILES} for key in ("old","new")}
        j["hashes"]=upgrade.hashes(plans)
        with tempfile.TemporaryDirectory() as tmp,patch.object(upgrade,"verify_host"), \
             patch.object(upgrade,"snapshots",return_value=plans), \
             patch.object(upgrade,"current_bytes",return_value=b"unknown"):
            with self.assertRaises(upgrade.h.Refused):upgrade.verify_transition(j,Path(tmp),FakeDocker())
