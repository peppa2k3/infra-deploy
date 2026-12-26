from pathlib import Path
import unittest
from control_v2 import model, iot_real_candidate as real
from infra_deploy.protocol import Rejected
from scripts import preflight_control_iot_real as pre
from test_control_v2 import P

P={**P,"aliases":{**P["aliases"],"iot-platform":{"repo":"iot-platform","template":"web8080-v1","domain":real.DOMAIN}}}
REL={"release":"1"*40,"images":{"app":"ghcr.io/peppa2k3/iot-platform@sha256:"+"2"*64}}

class Candidate(unittest.TestCase):
    def test_exact_layout(self):
        isolated,spec=real.compose_plan(P,REL)
        public,_=real.compose_plan(P,REL,public=True)
        self.assertEqual(spec["health_url"],"https://iot.techreview.io.vn/health")
        self.assertEqual(set(public["services"]),{"app","mongo","mosquitto"})
        self.assertEqual(real.MEM,768)
        self.assertEqual(real.CPU,450)
        self.assertEqual(pre.requirement(P),(2048,2000,2560,6144))
        for c in isolated["services"].values():
            self.assertNotIn("ports",c)
            self.assertEqual(c["labels"],{"traefik.enable":"false"})
            self.assertNotIn("proxy",c["networks"])
            for field in ("privileged","network_mode","devices","container_name","pid","ipc"):
                self.assertNotIn(field,c)
        self.assertEqual(public["services"]["mosquitto"]["ports"],["8883:8883"])
        self.assertNotIn("ports",public["services"]["mongo"])
        self.assertEqual(set(public["services"]["app"]["networks"]),{"app","proxy"})
        self.assertTrue(public["networks"]["app"]["internal"])
        self.assertEqual(public["services"]["app"]["environment"]["PC_CONTROL_ENABLED"],"false")
        self.assertEqual(public["services"]["app"]["environment"]["REAL_DEPLOYMENT"],"true")
        self.assertEqual(public["services"]["app"]["environment"]["MONGO_USER"],"iot_app")
        mounts=public["services"]["mosquitto"]["volumes"]
        self.assertTrue(all(x.get("read_only",False) and x["source"].startswith(real.BASE+"/mqtt/") for x in mounts if isinstance(x,dict)))
        self.assertFalse(any("ca.key" in str(x) or "/mqtt/certs'" in str(x) for x in mounts))
        self.assertEqual([x["target"] for x in mounts if isinstance(x,dict)],
                         ["/mosquitto/config","/mosquitto/certs/ca.crt","/mosquitto/certs/server.crt","/mosquitto/certs/server.key"])
    def test_refuses_unknown_or_tagged_image(self):
        for images in ({"app":"ghcr.io/other/iot@sha256:"+"3"*64},{"app":"ghcr.io/peppa2k3/iot-platform:latest"},
                       {"app":REL["images"]["app"],"db":real.MONGO},{"web":REL["images"]["app"]}):
            with self.assertRaises(Rejected): real.compose_plan(P,{**REL,"images":images})
        self.assertNotIn("iot-mqtt-v1",model.TYPES) # never register an unreviewed exception in generic policy
    def test_live_capacity_guard(self):
        with self.assertRaisesRegex(pre.h.Refused,"RAM"):pre.capacity(P,2214,3900,2,9000)
        with self.assertRaisesRegex(pre.h.Refused,"disk"):pre.capacity(P,3000,6000,2,6000)
        with self.assertRaisesRegex(pre.h.Refused,"CPUs"):pre.capacity(P,3000,6000,1,9000)
        with self.assertRaisesRegex(pre.h.Refused,"Overlap.*CPUs"):pre.capacity(P,3000,6000,2,6144)
        with self.assertRaisesRegex(pre.h.Refused,"Overlap.*RAM"):pre.capacity(P,2560,6000,3,6144)
        pre.capacity(P,2752,6000,3,6144)
    def test_source_still_exact_generic_guards(self):
        from scripts.upgrade_control_router import FILES, NEW_BROKER, sha
        for path,_,digest in FILES:
            self.assertEqual(sha((pre.SRC/path).read_bytes()),NEW_BROKER if path=="control_v2/broker.py" else digest)
