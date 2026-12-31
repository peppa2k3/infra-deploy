import copy
import json
import unittest
from unittest.mock import Mock,patch
from scripts import managed_app_release as m, handoff_managed_apps as h, release_iot_v16 as io, release_profile_v13 as p


class HandoffTests(unittest.TestCase):
    def test_freeze_just_legacy_target(self):
        io.release(io.RELEASE)
        original=io.prev.broker_bytes()
        new=h.new_broker(original)
        self.assertEqual(new.replace(h.FREEZE.encode(),b""),original)
        compile(new,"broker.py","exec")
        self.assertIn(b"Transferred to deploy account",new)
    def test_exact_images_only(self):
        m.release_valid("personal-profile",p.NEW)
        m.release_valid("iot-platform",io.RELEASE)
        bad=copy.deepcopy(io.RELEASE);bad["images"]["app"]="ghcr.io/peppa2k3/iot-platform:latest"
        with self.assertRaises(m.Refused):m.release_valid("iot-platform",bad)
    def test_plan_changes_only_app_images_and_route_marker(self):
        for app,r in (("personal-profile",p.NEW),("iot-platform",io.RELEASE)):
            ctl=object.__new__(m.Managed)
            ctl.app=app
            ctl.project,ctl.domain,ctl.primary,ctl.roles,ctl.fixed=m.APPS[app]
            key=f"traefik.http.middlewares.{ctl.project}.headers.customresponseheaders.X-Infra-Staging-Revision"
            ctl.template={"services":{k:{"image":"old","labels":{key:"old"},"volumes":["existing"]} for k in (*ctl.roles,*ctl.fixed)}}
            original=copy.deepcopy(ctl.template)
            v=ctl.render(r)
            self.assertEqual(ctl.template,original)
            for k in ctl.fixed:self.assertEqual(v["services"][k], original["services"][k])
            self.assertEqual(v["services"][ctl.primary]["labels"][key],m.marker(r["images"][ctl.primary]))
            for k in ctl.roles:self.assertEqual(v["services"][k]["volumes"],["existing"])
    def test_profile_apply_never_recreates_db(self):
        c=object.__new__(m.Managed);c.app="personal-profile";c.primary="web"
        c.prepare=Mock();c.compose=Mock();c.inspect=Mock(return_value="exited:0")
        c.status=Mock();c.fixed_snapshot=Mock(return_value={"db":("unchanged",[])})
        c.apply(p.NEW,{"db":("unchanged",[])},p.NEW)
        commands=[x.args[0] for x in c.compose.call_args_list]
        self.assertEqual([x[-1] for x in commands],["web","migrate","web"])
        self.assertIn("--no-deps",commands[1]);self.assertIn("--no-deps",commands[2])
    def test_iot_app_only(self):
        c=object.__new__(m.Managed);c.app="iot-platform";c.primary="app"
        c.prepare=Mock();c.compose=Mock();c.status=Mock();c.fixed_snapshot=Mock(return_value={"mongo":("same",[])})
        c.apply(io.RELEASE,{"mongo":("same",[])},io.BASE)
        self.assertEqual(len(c.compose.call_args_list),1);self.assertEqual(c.compose.call_args.args[0][-1],"app")
    def test_mount_order_is_not_a_change(self):
        mounts=[{"Destination":"/a","Source":"/one","RW":False},{"Destination":"/b","Source":"/two","RW":True}]
        def snap(ms):
            mock=Mock()
            mock.run.side_effect=["abc",json.dumps({"name":"/fixture","id":"abc","mounts":ms})]
            return h.ids(mock,"fixture")
        self.assertEqual(snap(mounts),snap(list(reversed(mounts))))
        changed=copy.deepcopy(mounts);changed[0]["Source"]="/different"
        self.assertNotEqual(snap(mounts),snap(changed))
        c=object.__new__(m.Managed);c.fixed=("mongo",);c.fixed_image={"mongo":"mongo"}
        c.inspect=Mock(side_effect=["mongo","healthy","id",json.dumps(mounts)])
        before=c.fixed_snapshot()
        c.inspect=Mock(side_effect=["mongo","healthy","id",json.dumps(list(reversed(mounts)))])
        self.assertEqual(before,c.fixed_snapshot())
        c.inspect=Mock(side_effect=["mongo","healthy","id",json.dumps(changed)])
        self.assertNotEqual(before,c.fixed_snapshot())
    def test_request_allowlist(self):
        self.assertEqual(m.parse('{"op":"status","app":"iot-platform"}')["op"],"status")
        with self.assertRaises(m.Refused):m.parse('{"op":"deploy","app":"all","expected":"x","candidate":{}}')


if __name__=="__main__":unittest.main()
