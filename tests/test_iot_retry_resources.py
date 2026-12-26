import copy
import unittest
from unittest.mock import patch
from pathlib import Path
from scripts import iot_retry_resources as retry
from scripts import bootstrap_pilot as h
from control_v2 import model
from test_iot_real_candidate import P,REL

class Docker:
    def __init__(self):
        self.objects={kind:{} for kind in ("container","volume","network","image")}
        self.users={}
    def run(self,args,timeout):
        if args[:2]==["inspect","--type"]:
            return model.data([self.objects[args[2]][args[3]]]).decode()
        kind="container" if args[0]=="ps" else args[0]
        if "--no-trunc" in args:return "\n".join(self.users.get(args[-1],[]))
        if "--filter" in args:
            return "\n".join(n for n,o in self.objects[kind].items()
                             if (o.get("Config",o).get("Labels") or {}).get(retry.PROJECT_LABEL)==retry.PROJECT)
        return "\n".join(self.objects[kind])

def fixture(names):
    d=Docker();expected=retry.real.compose_plan(P,REL)[0]["services"]
    if names:
        for net,n in retry.ALLOWED_NETWORKS.items():
            d.objects["network"][net]={"Name":net,"Driver":"bridge","Internal":net==retry.PRIVATE_NETWORK,"Containers":None,
                "Labels":{retry.PROJECT_LABEL:retry.PROJECT,"com.docker.compose.network":n}}
    for i,service in enumerate(names,1):
        config=expected[service]
        image_id="sha256:"+str(i)*64
        d.objects["image"][config["image"]]={"Id":image_id,"Config":{"Volumes":{}}}
        name=retry.PROJECT+"-"+service+"-1";cid=str(i)*64
        mem,cpu=retry.real.CAPS[service];mounts=[]
        for v in config.get("volumes",[]):
            if type(v) is str:
                n,dest=v.split(":");vol=retry.PROJECT+"_"+n
                mounts.append({"Type":"volume","Name":vol,"Destination":dest})
                d.objects["volume"][vol]={"Name":vol,"Driver":"local","Options":None,
                  "Labels":{retry.PROJECT_LABEL:retry.PROJECT,"com.docker.compose.volume":n}}
                d.users["volume="+vol]=[cid]
            else: mounts.append({"Type":"bind","Source":v["source"],"Destination":v["target"],"RW":False})
        d.objects["container"][name]={"Name":"/"+name,"Id":cid,"Image":image_id,"Config":{"Image":config["image"],"Labels":{
            retry.PROJECT_LABEL:retry.PROJECT,retry.SERVICE_LABEL:service,"com.docker.compose.oneoff":"False",
            "com.docker.compose.container-number":"1","traefik.enable":"false"}},
            "HostConfig":{"Memory":mem*1024*1024,"NanoCpus":cpu*1000000,"PidsLimit":config["pids_limit"],
            "Privileged":False,"NetworkMode":retry.PRIVATE_NETWORK,"RestartPolicy":{"Name":config["restart"]},
            "PortBindings":{},"PublishAllPorts":False,"ReadonlyRootfs":config.get("read_only",False),"CapDrop":config.get("cap_drop",[])},
            "State":{"Running":False,"Restarting":False,"Paused":False,"Dead":False,"Status":"created","Pid":0},
            "NetworkSettings":{"Networks":{retry.PRIVATE_NETWORK:{}},"Ports":{}},"Mounts":mounts}
    return d

class Retry(unittest.TestCase):
    def check(self,d,phase="stopped"):
        with patch.object(retry.prep,"checked_candidate",return_value=({"phase":phase,"release":REL},b"")):
            return retry.validate_stopped_candidate(P,REL,d,Path("/fake"))
    def test_no_partial_full(self):
        for names in ([],["mongo"],["app","mongo","mosquitto"]):
            d=fixture(names)
            self.assertEqual(len(self.check(d)["containers"]),len(names))
    def test_exact_pinned_image_declared_anonymous_volumes(self):
        d=fixture(["mongo","mosquitto"])
        for i,(svc,dest) in enumerate((("mongo","/data/configdb"),("mosquitto","/mosquitto/log")),1):
            obj=d.objects["container"][retry.PROJECT+"-"+svc+"-1"]
            vol=str(i+3)*64
            d.objects["image"][obj["Config"]["Image"]]["Config"]["Volumes"]={dest:{}}
            obj["Mounts"].append({"Type":"volume","Name":vol,"Destination":dest})
            d.objects["volume"][vol]={"Name":vol,"Driver":"local","Options":None,"Labels":None}
            d.users["volume="+vol]=[obj["Id"]]
        self.check(d)
        d.objects["container"][retry.PROJECT+"-mosquitto-1"]["Mounts"][-1]["Destination"]="/not-declared"
        with self.assertRaises(h.Refused):self.check(d)
    def test_drift_and_foreign(self):
        for change in (
            lambda d: d.objects["container"][retry.PROJECT+"-app-1"]["State"].update(Running=True),
            lambda d: d.objects["container"][retry.PROJECT+"-app-1"]["HostConfig"].update(Memory=0),
            lambda d: d.objects["container"][retry.PROJECT+"-app-1"]["Config"]["Labels"].update({"traefik.http.routers.x.rule":"Host(x)"}),
            lambda d: d.objects["network"][retry.PRIVATE_NETWORK]["Labels"].update({retry.PROJECT_LABEL:"foreign"}),
            lambda d: d.users.update({"network="+retry.PRIVATE_NETWORK:["b"*64]}),
            lambda d: d.users.update({"volume="+retry.PROJECT+"_mongo":["b"*64]}),
            lambda d: d.objects["volume"].update({retry.PROJECT+"_unexpected":{}}),
            lambda d: d.objects["container"].update({"foreign":copy.deepcopy(next(iter(d.objects["container"].values())))}),
        ):
            d=fixture(["app","mongo","mosquitto"]);change(d)
            with self.assertRaises(h.Refused):self.check(d)
        with self.assertRaises(h.Refused):self.check(fixture([]),"ready")
