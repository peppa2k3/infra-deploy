import copy
from pathlib import Path
import hashlib
import os
import tempfile
import types
import io
import unittest
from unittest.mock import patch
from scripts.iot_reserved_broker import guarded_bytes,verify_no_serve_processes
from control_v2 import model as m
from infra_deploy.protocol import Rejected
from test_control_v2 import P,FakeDocker

SOURCE=Path(__file__).resolve().parents[1]/"control_v2/broker.py"
G=types.ModuleType("control_v2.iot_reserved_test")
exec(compile(guarded_bytes(SOURCE.read_bytes()),"broker-test","exec"),G.__dict__)

PROFILE={"repo":"profile_personal","template":"profile-pg-v1","domain":"profile.techreview.io.vn"}
DEMO={"repo":"iot-platform","template":"web8080-v1","domain":"iot.techreview.io.vn"}
OLD={**P,"aliases":{"personal-profile":PROFILE,"iot-platform":DEMO}}
NEW={**OLD,"aliases":{"personal-profile":PROFILE},"max_apps":1,"memory_mib":1280,"cpu_millis":1550}
Q={"v":2,"env":"staging","app":"personal-profile","op":"deploy","expected":None,"release":"a"*40,
   "images":{"web":"ghcr.io/peppa2k3/profile_personal/web@sha256:"+"1"*64}}
ROLL={"v":2,"env":"staging","app":"personal-profile","op":"rollback","expected":"a"*40,"to":"b"*40}

def hash_(raw): return hashlib.sha256(raw).hexdigest()

class Docker(FakeDocker):
    def __init__(self):
        super().__init__()
        self.real_ids=[]
        self.real={}
    def run(self,args,timeout):
        if args[:2]==["ps","-q"]: return "\n".join(self.real_ids)
        if args[:4]==["inspect","--type","container","--format"] and args[-1] in self.real:
            return m.data(self.real[args[-1]]).decode()
        return super().run(args,timeout)

class Guard(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.root=Path(td.name)/"etc";self.state=Path(td.name)/"state";self.iot=self.root/"iot-real"
        for path in (self.root,self.root/"apps",self.iot,self.state,self.state/"releases"):path.mkdir(mode=0o700)
        self.d=Docker();self.write(self.root/"policy.json",OLD)
        self.b=G.Broker(root=self.root,state=self.state,docker=self.d,uid=os.getuid(),mem=lambda:4000,legacy=())
        self.m={"v":2,"account":"infra-ci-control","policy_sha256":hash_(m.data(OLD)),"public_key_sha256":"1"*64}
        self.j={"version":1,"phase":"completed","release":G._IOT_REAL_RELEASE,"old_policy":OLD,"old_marker":self.m,
                "demo_sha":{},"profile_sha":{},"key_sha":"2"*64,"sudo_sha":"3"*64}
        self.addCleanup(patch.stopall)
        patch.object(G.os,"sched_getaffinity",return_value={0,1}).start()
        self.calls=[]
        self.b.dispatch=lambda r:self.calls.append(r) or {"ok":True}
    def write(self,path,value):
        path.write_bytes(m.data(value));path.chmod(0o600)
    def complete(self):
        self.write(self.root/"policy.json",NEW)
        self.write(self.root/"installation.json",{**self.m,"policy_sha256":hash_(m.data(NEW))})
        self.write(self.iot/"cutover-state.json",self.j)
        refs={"app":G._IOT_REAL_RELEASE["images"]["app"],"mongo":G._IOT_REAL_MONGO,"mosquitto":G._IOT_REAL_MQTT}
        for i,(name,(mem,cpu)) in enumerate(G._IOT_REAL_CAPS.items()):
            cid=str(i+1)*12;self.d.real_ids.append(cid)
            self.d.real[cid]={"image":refs[name],"labels":{"com.docker.compose.project":G._IOT_REAL_PROJECT,"com.docker.compose.service":name},
                "running":True,"healthy":"healthy","mem":mem*1024*1024,"cpu":cpu*1000000,
                "pids":{"mongo":256,"app":128,"mosquitto":64}[name],"privileged":False}
    def test_normal_and_reload_under_lock(self):
        self.assertEqual(self.b.handle(Q),{"ok":True})
        self.complete()
        self.assertEqual(self.b.handle(Q),{"ok":True})
        self.assertEqual(self.b.spec,NEW)
    def test_full_peak_cap_and_rollback(self):
        self.complete();self.b.mem=lambda:2559
        for q in (Q,ROLL):
            with self.assertRaisesRegex(Rejected,"RAM"):self.b.handle(q)
        self.assertEqual(self.calls,[])
        self.b.mem=lambda:2560
        self.b.handle(ROLL);self.assertEqual(self.calls,[ROLL])
    def test_unknown_journal_and_private_candidate_refuse_status_allowed(self):
        self.complete();self.j["phase"]="public_starting";self.write(self.iot/"cutover-state.json",self.j)
        with self.assertRaisesRegex(Rejected,"incomplete"):self.b.handle(Q)
        status={"v":2,"env":"staging","app":"personal-profile","op":"status"}
        self.assertEqual(self.b.handle(status),{"ok":True})
        (self.iot/"cutover-state.json").unlink()
        with self.assertRaisesRegex(Rejected,"candidate"):self.b.handle(Q)
    def test_exact_iot_caps_and_health(self):
        self.complete();cid=self.d.real_ids[0]
        original=copy.deepcopy(self.d.real[cid])
        for key,value in (("cpu",1),("mem",1),("pids",1000),("privileged",True),("healthy","unhealthy"),("image","other")):
            self.d.real[cid]=dict(original,**{key:value})
            with self.assertRaisesRegex(Rejected,"limits|cap differs"):self.b.handle(Q)
        self.d.real[cid]=original
        self.d.real_ids.pop()
        with self.assertRaisesRegex(Rejected,"exact active"):self.b.handle(Q)
    def test_unknown_policy_marker_and_restricted_app(self):
        self.complete()
        self.write(self.root/"installation.json",self.m)
        with self.assertRaisesRegex(Rejected,"marker"):self.b.handle(Q)
        self.write(self.root/"installation.json",{**self.m,"policy_sha256":hash_(m.data(NEW))})
        with self.assertRaisesRegex(Rejected,"Only existing profile"):self.b.handle({**Q,"app":"iot-platform"})
        with self.assertRaisesRegex(Rejected,"Only existing profile"):self.b.handle({"v":2,"env":"staging","app":"personal-profile","op":"enroll","repo":"profile_personal","template":"profile-pg-v1"})
    def test_rolled_back_restore_old_policy_only_when_candidate_stopped(self):
        self.complete();self.j["phase"]="rolled_back";self.write(self.iot/"cutover-state.json",self.j)
        self.write(self.root/"policy.json",OLD);self.write(self.root/"installation.json",self.m)
        with self.assertRaisesRegex(Rejected,"rollback state uncertain"):self.b.handle(Q)
        self.d.real_ids=[];self.b.handle(Q)
    def test_release_guard_is_identical_after_canonical_json_roundtrip(self):
        from control_v2.iot_real_release import REVIEWED_RELEASES
        from infra_deploy.protocol import decode
        for ref in REVIEWED_RELEASES:
            self.assertEqual(guarded_bytes(SOURCE.read_bytes(),ref),
                             guarded_bytes(SOURCE.read_bytes(),decode(m.data(ref))))
    def test_transform_rejects_source_drift(self):
        with self.assertRaises(ValueError):guarded_bytes(SOURCE.read_bytes()+b"\n")

    def test_drain_old_entrypoint_no_kill(self):
        class Entry:
            name="123"
            def stat(self):return types.SimpleNamespace(st_uid=0)
            def __truediv__(self,name):
                self.assert_name=name
                return self
            def open(self,mode):
                return io.BytesIO(b"/usr/bin/python3\0-I\0-B\0/usr/local/lib/infra-control-v2/control_v2/serve.py\0")
        class Proc:
            def __init__(self,active):self.active=active
            def iterdir(self):
                if self.active: return [Entry()]
                return []
        with self.assertRaisesRegex(ValueError,"previous broker"):verify_no_serve_processes(Proc(True),timeout=0)
        verify_no_serve_processes(Proc(False),timeout=0)
        proc=Proc(True)
        with patch("scripts.iot_reserved_broker.time.sleep",side_effect=lambda _:setattr(proc,"active",False)):
            verify_no_serve_processes(proc,timeout=1)
