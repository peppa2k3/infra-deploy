"""Fixture tests for strict release/cgroup and phase admission."""
import copy
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from control_v2 import iot_phase_capacity as cap, iot_real_candidate as real, model
from infra_deploy.protocol import Rejected,target
from scripts.preflight_control_iot_real import DEMO_RELEASE
from test_iot_real_candidate import P,REL

PROFILE_REL={"release":"3"*40,"images":{"web":"ghcr.io/peppa2k3/profile_personal/web@sha256:"+"4"*64,
                                      "migrate":"ghcr.io/peppa2k3/profile_personal/migrate@sha256:"+"5"*64}}
def fixtures():
    projects={}
    releases={}
    for i,(app,rel) in enumerate(((cap.PROFILE,PROFILE_REL),(real.APP,DEMO_RELEASE)),1):
        alias=P["aliases"][app]
        compose,spec=model.render(P,model.binding(P,app,alias["repo"],alias["template"]))
        releases[app]=(compose,spec,rel,b"")
        project=target(app,"staging")
        projects[project]=[]
        for n,(service,conf) in enumerate(compose["services"].items(),1):
            running=service in {"web","db"}
            obj={"Id":str(i)+str(n)*63,"Config.Image":rel["images"].get(service,spec["static_images"].get(service)),
                "Config.Labels":{"com.docker.compose.project":project,"com.docker.compose.service":service},
                "HostConfig.Memory":int(conf["mem_limit"][:-1])*1024*1024,
                "HostConfig.NanoCpus":round(conf["cpus"]*1_000_000_000),
                "HostConfig.CpuQuota":0,"HostConfig.CpuPeriod":0,
                "HostConfig.RestartPolicy.Name":conf["restart"],"State.Status":"running" if running else "exited",
                "State.Running":running,"State.Restarting":False,"State.ExitCode":0,
                "State.Health":{"Status":"healthy"} if running else None,"State.OOMKilled":False,"State.Pid":123 if running else 0}
            projects[project].append(obj)
    return projects,releases

class FakeDocker:
    def __init__(self,p):self.projects=p
    def run(self,args,timeout):
        if args[0]=="ps":
            return "\n".join(o["Id"] for o in self.projects[args[-1].rsplit("=",1)[1]])
        if args[0]=="inspect":
            assert args[2]==cap.FORMAT
            for values in self.projects.values():
                for o in values:
                    if o["Id"]==args[-1]:
                        return "\n".join(json.dumps(o[k]) for k in cap.FIELDS)
        raise AssertionError("unexpected command")

class Capacity(unittest.TestCase):
    def test_boundaries(self):
        for phase,ram,cpu in (("before_stop",2112,1500),("after_stop",2112,1500),("future_profile",2560,2000)):
            self.assertEqual(cap.requirements(P,phase),(ram,cpu,6144))
            self.assertEqual(cap.validate_capacity(P,ram,3900,2,6144,phase),(ram,cpu,6144))
            for measurement in ((ram-1,3900,2,6144),(ram,3900,1,6144),(ram,3900,2,6143),(ram,ram-1,2,6144)):
                with self.assertRaises(Rejected):
                    cap.validate_capacity(P,*measurement,phase)
        self.assertEqual(cap.validate_capacity(P,2160,3900,2,9000,"after_stop"),(2112,1500,6144))
        with self.assertRaises(Rejected):
            cap.validate_capacity(P,2160,3900,2,9000,"future_profile")
    def check(self,projects,releases,running=True):
        with patch.object(cap,"validated_release",side_effect=lambda p,a,*_: releases[a]), patch.object(cap,"cgroup_limits"):
            return cap.validate_live_projects(P,FakeDocker(projects),running)
    def test_happy_and_stopped_demo(self):
        projects,releases=fixtures()
        self.assertEqual(set(self.check(projects,releases)["profile"]),{"web","db","initdb","migrate"})
        demo=projects[target(real.APP,"staging")][0]
        demo.update({"State.Running":False,"State.Status":"exited","State.ExitCode":143})
        releases.pop(real.APP) # archived before checking the stopped container
        self.check(projects,releases,False)
        releases[real.APP]=fixtures()[1][real.APP]
        with self.assertRaises(Rejected):self.check(projects,releases,True)
    def test_drift(self):
        for name,key,value in (("web","HostConfig.Memory",0),("db","HostConfig.NanoCpus",0),
          ("web","HostConfig.CpuQuota",1),("initdb","State.ExitCode",1),
          ("migrate","State.Running",True),("migrate","HostConfig.RestartPolicy.Name","always"),
          ("web","Config.Image","other"),("db","State.Health",{"Status":"unhealthy"}),
          ("db","State.OOMKilled",True)):
            with self.subTest(name=name,key=key):
                p,r=fixtures()
                next(o for o in p[target(cap.PROFILE,"staging")] if o["Config.Labels"]["com.docker.compose.service"]==name)[key]=value
                with self.assertRaises(Rejected):self.check(p,r)
        p,r=fixtures();p[target(cap.PROFILE,"staging")].pop()
        with self.assertRaises(Rejected):self.check(p,r)
        p,r=fixtures();p[target(real.APP,"staging")].append(copy.deepcopy(p[target(real.APP,"staging")][0]))
        with self.assertRaises(Rejected):self.check(p,r)

    def test_actual_cgroup_limits_v1_and_v2(self):
        cid="a"*64
        container={"State.Pid":42,"Id":cid}
        mem=512*1024*1024
        nano=650_000_000
        for version in (1,2):
            with tempfile.TemporaryDirectory() as root:
                root=Path(root)
                proc=root/"proc"/"42"
                proc.mkdir(parents=True)
                cg=root/"cg";cg.mkdir()
                name="/docker/"+cid
                if version==2:
                    (cg/"cgroup.controllers").touch()
                    (proc/"cgroup").write_text("0::"+name+"\n")
                    cgroup=cg/name.lstrip("/")
                    cgroup.mkdir(parents=True)
                    memory=cgroup/"memory.max";memory.write_text(str(mem))
                    (cgroup/"cpu.max").write_text("65000 100000")
                else:
                    (proc/"cgroup").write_text("1:memory:"+name+"\n2:cpu,cpuacct:"+name+"\n")
                    memory=cg/"memory"/name.lstrip("/")/"memory.limit_in_bytes"
                    memory.parent.mkdir(parents=True)
                    memory.write_text(str(mem))
                    cgroup=cg/"cpu,cpuacct"/name.lstrip("/")
                    cgroup.mkdir(parents=True)
                    (cgroup/"cpu.cfs_quota_us").write_text("65000")
                    (cgroup/"cpu.cfs_period_us").write_text("100000")
                cap.cgroup_limits(container,mem,nano,root/"proc",cg)
                memory.write_text("max")
                with self.assertRaises(Rejected):
                    cap.cgroup_limits(container,mem,nano,root/"proc",cg)
