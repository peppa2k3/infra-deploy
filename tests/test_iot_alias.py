import copy
from contextlib import nullcontext
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from scripts import upgrade_control_iot as u
from test_control_v2 import P, FakeDocker
from control_v2 import model
from infra_deploy.protocol import Rejected

class IoTAliasTests(unittest.TestCase):
    def setUp(self):
        self.p=copy.deepcopy(P)
        self.old,self.new,_=u.policy_pair(model.data(self.p))
    def test_only_alias_and_quotas_unchanged(self):
        self.assertEqual({**self.new,"aliases":self.old["aliases"]},self.old)
        for k,v in self.old["aliases"].items():
            bind=model.binding(self.old,k,v["repo"],v["template"])
            self.assertEqual(model.render(self.old,bind),model.render(self.new,bind))
        b=model.binding(self.new,u.ALIAS,"iot-platform","web8080-v1")
        c,m=model.render(self.new,b)
        self.assertEqual(m["images"]["web"]["repository"],"ghcr.io/peppa2k3/iot-platform")
        self.assertEqual(c["services"]["web"]["mem_limit"],"192m")
        self.assertNotIn("ports",c["services"]["web"])
        self.assertTrue(u.policy_pair(model.data(self.new))[2])
        for bad in ({**self.new,"memory_mib":1920},{**self.new,"aliases":{**self.new["aliases"],u.ALIAS:{**u.IOT,"domain":"wrong.techreview.io.vn"}}}):
            with self.assertRaises((u.h.Refused,Rejected)):u.policy_pair(model.data(bad))
        with self.assertRaises(u.h.Refused):u.policy_pair(model.data(self.old)+b"\n")
    def test_no_writes_preview_and_replay(self):
        r=(self.old,self.new,False,False,b"marker",{},'key','sudo')
        completed=(self.old,self.new,True,True,b"marker",{},'key','sudo')
        with patch.object(u.os,"geteuid",return_value=0), patch.object(u.os,"umask"), patch.object(u,"operation_lock",return_value=nullcontext()), patch.object(u,"verify",return_value=r),patch.object(u,"preflight"),patch.object(u,"atomic_write") as write:
            u.upgrade(False);write.assert_not_called()
        with patch.object(u.os,"geteuid",return_value=0), patch.object(u.os,"umask"),patch.object(u,"operation_lock",return_value=nullcontext()),patch.object(u,"verify",side_effect=[r,r,completed]),patch.object(u,"preflight"),patch.object(u,"atomic_write") as write:
            u.upgrade(True)
            self.assertEqual([x.args for x in write.call_args_list],[(u.b.ROOT/"policy.json",model.data(self.new)),(u.b.MARK,b"marker")])
        with patch.object(u.os,"geteuid",return_value=0),patch.object(u.os,"umask"),patch.object(u,"operation_lock",return_value=nullcontext()),patch.object(u,"verify",return_value=completed),patch.object(u,"preflight") as pre,patch.object(u,"atomic_write") as write:
            u.upgrade(True);write.assert_not_called();pre.assert_not_called()
    def test_actual_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)
            for n in ("root","state","root/apps","state/releases"):
                (path/n).mkdir(mode=0o700)
            p=path/"root/policy.json";p.write_bytes(model.data(self.old));p.chmod(0o600)
            d=FakeDocker()
            b=u.Broker(path/"root",path/"state",d,uid=u.os.getuid(),mem=lambda:4096,legacy=())
            b.enroll(model.binding(self.old,"personal-profile","profile_personal","profile-pg-v1"))
            with patch.object(u,"Broker",return_value=b),patch.object(u,"Docker"),patch.object(u.os,"sched_getaffinity",return_value={0,1}),patch("control_v2.broker.shutil.disk_usage",return_value=type("Disk",(),{"free":16*1024**3})()):
                u.preflight(self.new)
                d.labels["collision"]={"traefik.http.routers.conflict.rule":"Host(`iot.techreview.io.vn`)"}
                with self.assertRaisesRegex(Rejected,"overlaps"):u.preflight(self.new)
                d.labels={};b.mem=lambda:100
                with self.assertRaisesRegex(u.h.Refused,"RAM"):u.preflight(self.new)
    def test_exact_installed_broker_and_marker(self):
        # Simulated exact installed files use source bytes, never real host credentials.
        key="ssh-ed25519 fixture"
        marker=model.data({"v":2,"account":u.b.USER,"policy_sha256":u.sha(model.data(self.old)),
                           "public_key_sha256":u.sha(key.encode())})
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            paths={n:root/n for n in ("etc","state","lib","home","sudo","marker")}
            for n in ("etc","state","lib","home"):(root/n).mkdir()
            for n in ("etc/apps","etc/registry","state/releases","lib/control_v2","lib/infra_deploy","home/.ssh"):(root/n).mkdir()
            raw={paths["etc"]/"policy.json":model.data(self.old),paths["home"]/".ssh/authorized_keys":
                 b'restrict,command="/usr/local/sbin/infra-control-key" '+key.encode()+b' infra-ci-control\n',
                 paths["sudo"]:b'infra-ci-control ALL=(root) NOPASSWD: /usr/local/sbin/infra-control-host ""\n',paths["marker"]:marker}
            def path(rel):return root/"lib"/rel if not rel.startswith("bin/") else root/Path(rel).name
            for rel,mode,digest in u.FILES:
                dest=path(rel);dest.touch();raw[dest]=(u.SRC/rel).read_bytes()
            with patch.multiple(u.b,ROOT=paths["etc"],STATE=paths["state"],LIB=paths["lib"],HOME=paths["home"],SUDO=paths["sudo"],MARK=paths["marker"],
                                check_user=lambda:True,sole_sudo_rule=lambda _:True),patch.object(u.h,"check_dir",return_value=True),patch.object(u.h,"check_parents"),patch.object(u.h,"public_key",return_value=key),patch.object(u.h,"run"),patch.object(u,"installed_file",side_effect=path),patch.object(u,"exact_file",side_effect=lambda p,*_:raw[p]),patch.object(u,"profile_snapshot",return_value={}):
                self.assertFalse(u.verify()[2])
                raw[paths["marker"]]=b"drift"
                with self.assertRaisesRegex(u.h.Refused,"marker"):u.verify()
                raw[paths["marker"]]=marker
                raw[path("control_v2/broker.py")]=b"drift"
                with self.assertRaisesRegex(u.h.Refused,"Installed file drift"):u.verify()
