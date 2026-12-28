import unittest
from unittest.mock import patch
from control_v2 import iot_v14_candidate as v
from control_v2.iot_v14_guard import guarded_bytes
from scripts.migrate_iot_real import broker_bytes
from infra_deploy.protocol import Rejected
from test_iot_real_candidate import P
REL={"release":"1"*40,"images":{"app":"ghcr.io/peppa2k3/iot-platform@sha256:"+"2"*64,"provisioner":"ghcr.io/peppa2k3/iot-platform@sha256:"+"3"*64}}
class V14Candidate(unittest.TestCase):
    def test_isolation_and_caps(self):
        with patch.object(v,"RELEASE",REL):
            private=v.compose_plan(P,REL)
            public=v.compose_plan(P,REL,public=True)
        self.assertEqual(set(private["services"]),set(v.CAPS))
        self.assertEqual(sum(c[0] for c in v.CAPS.values()),832)
        self.assertEqual(sum(c[1] for c in v.CAPS.values()),450)
        for name,c in private["services"].items():
            self.assertEqual(c["labels"],{"traefik.enable":"false"})
            self.assertNotIn("ports",c)
            self.assertNotIn("proxy",c["networks"])
            self.assertEqual(c["mem_limit"],f"{v.CAPS[name][0]}m")
        self.assertEqual(public["services"]["mosquitto"]["ports"],["8883:8883"])
        self.assertEqual(public["services"]["app"]["networks"],["app","proxy"])
        self.assertEqual(private["services"]["mosquitto"]["networks"]["app"]["aliases"],[v.DOMAIN])
        for name in ("app","provisioner"):
            self.assertEqual(len(private["services"][name]["volumes"]),1)
            self.assertTrue(private["services"][name]["volumes"][0]["read_only"])
        self.assertNotIn("IOT_DYNSEC_PASSWORD",private["services"]["app"]["environment"])
        self.assertNotIn("MONGO_PASSWORD",private["services"]["provisioner"]["environment"])
        self.assertEqual(private["services"]["mongo"],public["services"]["mongo"])
    def test_reject_unknown(self):
        with patch.object(v,"RELEASE",REL):
            with self.assertRaises(Rejected):v.compose_plan(P,{**REL,"release":"4"*40})
    def test_guard_only_exact_v14_and_old_fallback(self):
        with patch.object(v,"RELEASE",REL):
            raw=guarded_bytes(broker_bytes(True))
        compile(raw,"guard","exec")
        self.assertIn(b"v14-state.json",raw)
        self.assertIn(b"self.iot_v13_reservation(r)",raw)
        self.assertIn(b"1280+832+self.spec['reserve_mib']",raw)

class V14GuardRuntime(unittest.TestCase):
    def test_completed_guard_checks_full_policy_marker_and_peak(self):
        import os,tempfile,types,hashlib
        from pathlib import Path
        from test_iot_reserved_broker import Docker,OLD,NEW,Q,ROLL
        from control_v2 import model
        def digest(raw):return hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"root";state=Path(d)/"state";iot=root/"iot-real"
            for path in (root,root/"apps",iot,state,state/"releases"):path.mkdir(mode=0o700)
            def write(path,obj):
                path.write_bytes(model.data(obj));path.chmod(0o600)
            marker={"v":2,"account":"infra-ci-control","policy_sha256":digest(model.data(OLD)),"public_key_sha256":"1"*64}
            legacy={"version":1,"phase":"completed","release":v.V13,"old_policy":OLD,"old_marker":marker,
                    "demo_sha":{},"profile_sha":{},"key_sha":"2"*64,"sudo_sha":"3"*64}
            write(root/"policy.json",NEW)
            write(root/"installation.json",{**marker,"policy_sha256":digest(model.data(NEW))})
            write(iot/"cutover-state.json",legacy)
            j={k:None for k in ("mongo_id","mongo_mounts","mqtt_volume","mqtt_mounts","runtime_sha","passwd_sha","env_sha","profile_sha")}
            j.update(version=1,phase="completed",release=REL,legacy_sha=digest(model.data(legacy)))
            write(iot/"v14-state.json",j)
            G=types.ModuleType("control_v2.v14_guard_fixture")
            with patch.object(v,"RELEASE",REL):
                exec(compile(guarded_bytes(broker_bytes(True)),"guard","exec"),G.__dict__)
            docker=Docker();b=G.Broker(root=root,state=state,docker=docker,uid=os.getuid(),mem=lambda:2624,legacy=())
            b.dispatch=lambda q:{"ok":True}
            refs={"mongo":v.legacy.MONGO,"mosquitto":v.legacy.MQTT,**REL["images"]}
            for i,(name,(mem,cpu)) in enumerate(v.CAPS.items()):
                cid=str(i+1)*12;docker.real_ids.append(cid)
                docker.real[cid]={"image":refs[name],"labels":{"com.docker.compose.project":v.PROJECT,"com.docker.compose.service":name},
                    "running":True,"healthy":"healthy","mem":mem*1048576,"cpu":cpu*1000000,
                    "pids":v.PIDS[name],"privileged":False}
            with patch.object(G.os,"sched_getaffinity",return_value={0,1}):
                self.assertEqual(b.handle(Q),{"ok":True})
                b.mem=lambda:2623
                with self.assertRaisesRegex(Rejected,"capacity"):b.handle(ROLL)
                b.mem=lambda:4000
                write(root/"installation.json",marker)
                with self.assertRaisesRegex(Rejected,"marker"):b.handle(Q)
                write(root/"installation.json",{**marker,"policy_sha256":digest(model.data(NEW))})
                write(root/"policy.json",{**NEW,"reserve_mib":NEW["reserve_mib"]+1})
                with self.assertRaisesRegex(Rejected,"policy"):b.handle(Q)
                write(root/"policy.json",NEW)
                write(iot/"v14-state.json",{**j,"phase":"public_starting"})
                with self.assertRaisesRegex(Rejected,"not completed"):b.handle(Q)
                write(iot/"v14-state.json",j)
                docker.real_ids.pop()
                with self.assertRaisesRegex(Rejected,"Missing IoT"):b.handle(Q)

class V14LegacyCommitValidation(unittest.TestCase):
    def test_current_profile_snapshot_not_frozen_historical(self):
        from scripts import migrate_iot_v14 as host
        from unittest.mock import Mock
        legacy={"profile_sha":{"historic":"digest"},"old_policy":{"original":"policy"}}
        current={"current":"digest"};rel={"release":"current"}
        with patch.object(host.m,"narrow",return_value={"narrowed":"policy"}), \
             patch.object(host.m,"fixed_snapshot",return_value=(current,rel)), \
             patch.object(host.m,"Ops") as ops, \
             patch.object(host.capacity,"validated_release",return_value=({}, {}, rel, b"")), \
             patch.object(host.capacity,"validate_project") as validate:
            self.assertEqual(host.verify_legacy_commit(Mock(),legacy),current)
            ops.return_value.verify_commit.assert_called_once_with({**legacy,"profile_sha":current})
            validate.assert_called_once()
            self.assertEqual(legacy["profile_sha"],{"historic":"digest"})
            with self.assertRaises(host.h.Refused):host.verify_legacy_commit(Mock(),legacy,{"other":"snapshot"})
