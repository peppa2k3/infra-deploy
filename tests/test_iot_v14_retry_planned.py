import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock,patch
from scripts import migrate_iot_v14 as h, retry_iot_v14_planned as retry
from control_v2 import model
from test_iot_real_candidate import P

class PhaseAdmission(unittest.TestCase):
    def test_old_and_new_caps(self):
        self.assertEqual(h.capacity_requirements(P,"old_running"),(2112,1500,6144))
        self.assertEqual(h.capacity_requirements(P,"new_start"),(2176,1500,6144))
        with self.assertRaises(h.h.Refused):h.capacity_requirements(P,"unknown")
    def test_bounded_wait_does_not_waive_threshold(self):
        low={"MemAvailable":2175,"MemTotal":3900}
        high={**low,"MemAvailable":2176}
        with patch.object(h.time,"sleep") as sleep, patch.object(h,"memory_read",return_value=high):
            self.assertEqual(h.wait_available(low,2176,"new_start"),high)
            sleep.assert_called_once_with(3)
        with patch.object(h.time,"sleep") as sleep, patch.object(h,"memory_read",return_value=low):
            self.assertEqual(h.wait_available(low,2176,"new_start"),low)
            self.assertEqual(sleep.call_count,15)
            self.assertEqual(h.wait_available(low,2176,"old_running"),low)
            self.assertEqual(sleep.call_count,15)
    def test_only_exact_stopped_services_before_new_start(self):
        d=Mock();ops=h.Ops(d,reuse_images=True);j={}
        with patch.object(ops,"validate",return_value=({},{"app":{"State":{"Running":True}},"mosquitto":{"State":{"Running":False}}})),patch.object(h,"capacity_check") as cap,patch.object(ops,"start") as start:
            with self.assertRaises(h.h.Refused):ops.start_private(j)
            cap.assert_not_called();start.assert_not_called()
        with patch.object(ops,"validate",return_value=({},{"app":{"State":{"Running":False}},"mosquitto":{"State":{"Running":False}}})),patch.object(h,"capacity_check",side_effect=h.h.Refused("RAM")) as cap,patch.object(ops,"start") as start:
            with self.assertRaises(h.h.Refused):ops.start_private(j)
            cap.assert_called_once_with({},d,"new_start");start.assert_not_called()

class RetryPreview(unittest.TestCase):
    def setUp(self):
        self.old={"phase":"rolled_back","env_sha":None,"verified":"identity"}
        self.new={**self.old,"phase":"planned"}
        self.raw=model.data(self.old);self.fail=model.data(retry.EXPECTED_FAILURE)
        self.patches=[
            patch.object(retry,"exact_file",side_effect=lambda p,*a:self.raw if p==h.STATE else self.fail if p==h.FAILURE else b"guard"),
            patch.object(h,"exists",return_value=False),
            patch.object(h.m,"broker_bytes",return_value=b"guard"),
            patch.object(h,"Ops"),
            patch.object(h,"baseline",return_value=self.new)]
        self.mocks=[p.start() for p in self.patches];self.addCleanup(lambda:[p.stop() for p in reversed(self.patches)])
        self.ops=self.mocks[3].return_value;self.ops.verify_staged_images.return_value=("id1","id2")
    def test_exact_rolled_back_state_and_cached_images_only(self):
        d=Mock()
        raw,failure,new,ids,ops=retry.preview(d)
        self.assertEqual((raw,failure,new,ids),(self.raw,self.fail,self.new,("id1","id2")))
        self.mocks[3].assert_called_once_with(d,reuse_images=True)
        self.ops.validate.assert_called_once_with(self.old)
        self.ops.verify_staged_images.assert_called_once()
        d.run.assert_not_called()
    def test_refuses_changed_state_failure_and_artifacts(self):
        bad_fail=self.fail;self.fail=model.data({**retry.EXPECTED_FAILURE,"phase":"stopped"})
        with self.assertRaises(h.h.Refused):retry.preview(Mock())
        self.fail=bad_fail;self.mocks[1].return_value=True
        with self.assertRaises(h.h.Refused):retry.preview(Mock())
        self.mocks[1].return_value=False;self.mocks[4].return_value={**self.new,"verified":"other"}
        with self.assertRaises(h.h.Refused):retry.preview(Mock())
    def test_apply_archives_then_rearms_and_no_mutation_if_archive_fails(self):
        with patch.object(retry,"archive",side_effect=OSError("archive")) as archive,patch.object(h,"save") as save,patch.object(h,"converge") as converge:
            with self.assertRaises(OSError):retry.apply(Mock())
            save.assert_not_called();converge.assert_not_called()
        with patch.object(retry,"archive") as archive,patch.object(h,"save") as save,patch.object(h,"converge") as converge:
            retry.apply(Mock())
            archive.assert_called_once_with(self.raw,self.fail)
            save.assert_called_once_with(self.new)
            converge.assert_called_once_with(self.new,self.ops,save)

class Archive(unittest.TestCase):
    def test_archive_no_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            with patch.object(h,"ROOT",root),patch.object(retry,"exact_file",side_effect=lambda p,*a:p.read_bytes()):
                a=retry.archive(b"old",b"failure")
                self.assertEqual((a/h.STATE.name).read_bytes(),b"old")
                self.assertEqual((a/h.FAILURE.name).read_bytes(),b"failure")
                with self.assertRaises(h.h.Refused):retry.archive(b"old",b"failure")
                self.assertEqual((a/h.STATE.name).read_bytes(),b"old")
