import unittest
from unittest.mock import Mock
from control_v2.iot_v14_transaction import converge,recover,forward
class Transaction(unittest.TestCase):
    def test_success_and_barrier(self):
        events=[];ops=Mock()
        ops.start_public.side_effect=lambda s:events.append(("expose",s["phase"]))
        out=converge({"phase":"planned"},ops,lambda s:events.append(("save",s["phase"])))
        self.assertEqual(out["phase"],"completed")
        self.assertLess(events.index(("save","committed")),events.index(("expose","public_starting")))
        ops.restore_legacy.assert_not_called()
    def test_each_precommit_failure_restores(self):
        for method in ("stage","stop_legacy","initialize","start_private","verify_private"):
            ops=Mock();getattr(ops,method).side_effect=RuntimeError()
            state=[]
            with self.assertRaises(RuntimeError):converge({"phase":"planned"},ops,lambda s:state.append(s))
            self.assertEqual(state[-1]["phase"],"rolled_back")
            ops.restore_legacy.assert_called_once()
            ops.start_public.assert_not_called()
    def test_after_barrier_failure_never_static_rollback(self):
        for method in ("start_public","verify_public","install_reservation"):
            ops=Mock();getattr(ops,method).side_effect=RuntimeError()
            state=[]
            with self.assertRaises(RuntimeError):converge({"phase":"planned"},ops,lambda s:state.append(s))
            self.assertEqual(state[-1]["phase"],"public_starting")
            ops.restore_legacy.assert_not_called()
            with self.assertRaises(Exception):recover(state[-1],ops,lambda s:None)
            out=forward(state[-1],Mock(),lambda s:None)
            self.assertEqual(out["phase"],"completed")
    def test_ambiguous_durable_barrier_error(self):
        ops=Mock()
        def save(s):
            if s["phase"]=="committed":raise OSError()
        with self.assertRaises(OSError):converge({"phase":"planned"},ops,save)
        ops.restore_legacy.assert_not_called();ops.start_public.assert_not_called()
