"""Fault-injection at every journalled cutover phase, no actual Docker or devices."""
from copy import deepcopy
import unittest
from control_v2.iot_cutover_transaction import converge,recover
from scripts import migrate_iot_real as cli
from test_iot_real_candidate import P,REL

class Fixture:
    def __init__(self,fail=None):
        self.history=[];self.demo=True;self.real=False;self.private=False;self.policy="old";self.archived=False
        self.profile="untouched";self.fail=fail;self.once=False
    def call(self,name,apply):
        self.history.append(name);apply()
        if name==self.fail and not self.once:
            self.once=True;raise RuntimeError("injected failure after attempted side effect")
    def narrow_policy(self,s):self.call("narrow",lambda:setattr(self,"policy","narrow"))
    def archive_demo_files(self,s):self.call("archive",lambda:setattr(self,"archived",True))
    def stop_demo(self,s):self.call("stop_demo",lambda:setattr(self,"demo",False))
    def prepare_private(self,s):
        assert not self.demo and self.policy=="narrow"
        self.call("private",lambda:setattr(self,"private",True))
    def start_public(self,s):
        assert not self.demo and self.policy=="narrow" and self.private
        self.call("public",lambda:setattr(self,"real",True))
    def verify_public(self,s):self.call("verify",lambda:None)
    def verify_commit(self,s):self.call("commit",lambda:None)
    def withdraw_candidate(self,s):
        def withdraw():self.real=False;self.private=False
        self.call("withdraw",withdraw)
    def restore_demo_files(self,s):self.call("restore_files",lambda:setattr(self,"archived",False))
    def start_demo(self,s):
        assert not self.real; self.call("restore_demo",lambda:setattr(self,"demo",True))
    def verify_demo(self,s):assert self.demo and not self.real;self.history.append("verify_demo")
    def restore_policy(self,s):
        assert self.demo and not self.real and not self.archived
        self.call("restore_policy",lambda:setattr(self,"policy","old"))
    def verify_rollback(self,s):
        assert self.demo and not self.real and not self.archived and self.policy=="old"
        self.history.append("verify_rollback")
class Transaction(unittest.TestCase):
    def test_success_then_explicit_rollback(self):
        f=Fixture();logs=[]
        s=converge({"phase":"planned","release":REL},f,lambda x:logs.append(deepcopy(x)))
        self.assertEqual(s["phase"],"completed")
        self.assertFalse(f.demo);self.assertTrue(f.real);self.assertEqual(f.policy,"narrow")
        self.assertEqual(f.profile,"untouched")
        self.assertLess(f.history.index("stop_demo"),f.history.index("private"))
        self.assertLess(f.history.index("private"),f.history.index("public"))
        self.assertEqual(recover(s,f,lambda x:logs.append(deepcopy(x)))["phase"],"rolled_back")
        self.assertTrue(f.demo);self.assertFalse(f.real);self.assertEqual(f.policy,"old")
        self.assertEqual(f.profile,"untouched")
    def test_fault_after_every_side_effect_restores_demo_before_policy(self):
        for name in ("narrow","archive","stop_demo","private","public","verify","commit"):
            with self.subTest(phase=name):
                f=Fixture(name);logs=[]
                with self.assertRaisesRegex(RuntimeError,"exact prior demo restored"):
                    converge({"phase":"planned","release":REL},f,lambda x:logs.append(deepcopy(x)))
                self.assertEqual(logs[-1]["phase"],"rolled_back")
                self.assertTrue(f.demo);self.assertFalse(f.real);self.assertFalse(f.archived)
                self.assertEqual(f.policy,"old");self.assertEqual(f.profile,"untouched")
                self.assertLess(f.history.index("withdraw"),f.history.index("restore_demo"))
                self.assertLess(f.history.index("verify_demo"),f.history.index("restore_policy"))
    def test_recovery_failure_does_not_grant_old_alias_until_route_restored(self):
        f=Fixture("withdraw");f.demo=False;f.real=True;f.policy="narrow";f.archived=True
        logs=[]
        with self.assertRaises(RuntimeError):recover({"phase":"public_starting"},f,lambda x:logs.append(deepcopy(x)))
        self.assertEqual(logs[-1]["phase"],"rolling_back")
        self.assertEqual(f.policy,"narrow")
        self.assertEqual(recover(logs[-1],f,lambda x:logs.append(deepcopy(x)))["phase"],"rolled_back")
    def test_narrow_policy_preserves_profile_and_denies_additional_generic_slot(self):
        got=cli.narrow(P)
        self.assertEqual(got["aliases"],{"personal-profile":P["aliases"]["personal-profile"]})
        self.assertEqual((got["max_apps"],got["memory_mib"],got["cpu_millis"]),(1,1280,1550))
        for name in ("zone","staging_zone","proxy","owner","owner_email","repo_prefix","reserve_mib","min_free_mib"):
            self.assertEqual(got[name],P[name])
        from control_v2 import model
        alias=P["aliases"]["personal-profile"]
        bind=model.binding(P,"personal-profile",alias["repo"],alias["template"])
        self.assertEqual(model.render(P,bind),model.render(got,bind))
        with self.assertRaises(Exception):model.binding(got,"iot-platform","iot-platform","web8080-v1")
