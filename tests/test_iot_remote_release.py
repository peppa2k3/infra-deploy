import contextlib
import unittest
from unittest.mock import patch, Mock, call

from scripts import iot_remote_release as r

OLD={"release":r.LEGACY_RELEASE["release"],"phase":"rolled_back","health":"demo_healthy_candidate_stopped"}
NEW={"release":r.APPROVED_RELEASE["release"],"phase":"rolled_back","health":"demo_healthy_candidate_stopped"}
HEALTHY={"release":r.APPROVED_RELEASE["release"],"phase":"completed","health":"healthy"}

class RemoteReleaseTests(unittest.TestCase):
    def setUp(self):
        self.journal=None
        def record(step,outcome):
            self.journal={"step":step,"outcome":outcome}
        self.record=Mock(side_effect=record)
        self.patches=[patch.object(r,"deployment_lock",contextlib.nullcontext),
            patch.object(r,"attempt",side_effect=lambda:self.journal),
            patch.object(r,"record",self.record),
            patch.object(r,"run_fixed"),
            patch.object(r,"host_snapshot")]
        self.mocks=[x.start() for x in self.patches]
        self.addCleanup(lambda:[x.stop() for x in reversed(self.patches)])

    def test_legacy_exact_transition_then_cutover(self):
        r.host_snapshot.side_effect=[OLD,NEW,HEALTHY]
        self.assertEqual(r.deploy()["result"],"deployed")
        self.assertEqual(r.run_fixed.call_args_list,[call(x) for x in (
            "upgrade_preview","upgrade_apply","migrate_preview","migrate_apply")])
        self.assertEqual(self.journal,{"step":"verify","outcome":"completed"})
        r.host_snapshot.side_effect=[HEALTHY]
        self.assertEqual(r.deploy()["result"],"already_healthy")
        self.assertEqual(r.run_fixed.call_count,4)

    def test_settled_new_candidate_skips_upgrade(self):
        r.host_snapshot.side_effect=[NEW,HEALTHY]
        self.assertEqual(r.deploy()["result"],"deployed")
        self.assertEqual(r.run_fixed.call_args_list,[call("migrate_preview"),call("migrate_apply")])

    def test_failure_consumes_attempt_and_no_repeat(self):
        r.host_snapshot.return_value=NEW
        r.run_fixed.side_effect=RuntimeError("SECRET MUST NOT LEAK")
        with self.assertRaises(RuntimeError):r.deploy()
        self.assertEqual(self.journal,{"step":"migrate_preview","outcome":"failed"})
        with self.assertRaises(r.h.Refused):r.deploy()
        self.assertEqual(r.run_fixed.call_count,1)

    def test_interrupted_attempt_requires_admin(self):
        self.journal={"step":"migrate_apply","outcome":"running"}
        r.host_snapshot.return_value=NEW
        with self.assertRaises(r.h.Refused):r.deploy()
        r.run_fixed.assert_not_called()

    def test_partial_transition_not_retried(self):
        r.host_snapshot.return_value={**NEW,"phase":"private_starting"}
        with self.assertRaises(r.h.Refused):r.deploy()
        r.run_fixed.assert_not_called()
        self.record.assert_not_called()

    def test_old_transition_must_settle(self):
        r.host_snapshot.side_effect=[OLD,OLD]
        with self.assertRaises(r.h.Refused):r.deploy()
        self.assertEqual(self.journal,{"step":"upgrade_apply","outcome":"failed"})
        self.assertEqual(r.run_fixed.call_count,2)

    def test_final_health_required(self):
        r.host_snapshot.side_effect=[NEW,NEW]
        with self.assertRaises(r.h.Refused):r.deploy()
        self.assertEqual(self.journal,{"step":"verify","outcome":"failed"})

class FixedCommandTests(unittest.TestCase):
    def test_no_remote_parameters(self):
        with patch.object(r,"exact_file"), patch.object(r.subprocess,"run",return_value=Mock(returncode=0)) as run:
            r.run_fixed("migrate_apply")
        argv=run.call_args.args[0]
        self.assertEqual(argv,["/usr/bin/python3","-I","-B",str(r.SRC/"scripts/migrate_iot_real.py"),
            "--retry","--apply","--approve-public-mqtt","--approve-demo-downtime"])
        self.assertEqual(run.call_args.kwargs["stdin"],r.subprocess.DEVNULL)
        with self.assertRaises(KeyError):r.run_fixed("other.py")

    def test_last_failure_is_bounded(self):
        with patch.object(r,"exists",return_value=True), patch.object(r,"exact_file",return_value=b'{"version":1,"phase":"public_starting","category":"SECRET"}'):
            self.assertIsNone(r.last_migration_failure())
        with patch.object(r,"exists",return_value=True), patch.object(r,"exact_file",return_value=b'{"version":1,"phase":"public_starting","category":"Refused"}'):
            self.assertEqual(r.last_migration_failure(),{"phase":"public_starting","category":"Refused"})
