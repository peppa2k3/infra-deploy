import contextlib
import hashlib
import json
from unittest import TestCase
from unittest.mock import patch
from scripts import iot_v14_remote_release as r
from scripts import enroll_iot_v14_remote as e

class GateTests(TestCase):
    def test_wrappers_and_sudo_exact(self):
        self.assertTrue(e.sole_sudo_rules(f"(root) NOPASSWD: {e.HOST} status, {e.HOST} deploy"))
        for text in (f"(root) NOPASSWD: {e.HOST} *",f"(root) NOPASSWD: {e.HOST} status, {e.HOST} deploy, /bin/sh"):
            self.assertFalse(e.sole_sudo_rules(text))
        with self.assertRaises(e.h.Refused):e.enroll(True)
    def test_fixed_argv_no_remote_input(self):
        with patch.object(r,"exact_file"),patch.object(r.subprocess,"run") as proc:
            proc.return_value.returncode=0
            r.run_fixed("apply")
            actual=proc.call_args.args[0]
            self.assertEqual(actual,["/usr/bin/python3","-I","-B",str(r.SRC/"scripts/migrate_iot_v14.py"),"--apply"])
            self.assertEqual(proc.call_args.kwargs["stdin"],r.subprocess.DEVNULL)
            self.assertEqual(proc.call_args.kwargs["stdout"],r.subprocess.DEVNULL)
            self.assertEqual(proc.call_args.kwargs["timeout"],3000)
            for step in ("preview","verify"):
                r.run_fixed(step)
                self.assertEqual(proc.call_args.kwargs["timeout"],180)
            with self.assertRaises(KeyError):r.run_fixed("recover")
    def test_one_attempt_consumed_before_preview_and_no_rearm(self):
        journal={}
        started={"release":r.APPROVED_RELEASE["release"],"phase":"not_started","health":"verified_predecessor"}
        def record(step,outcome):journal.update(step=step,outcome=outcome)
        def child(step):
            self.assertEqual(journal,{"step":step,"outcome":"running"})
            raise r.h.Refused("fixture failure with secret not logged")
        with patch.object(r,"deployment_lock",return_value=contextlib.nullcontext()),patch.object(r,"verify_grant"),patch.object(r,"attempt",side_effect=lambda:dict(journal) if journal else None),patch.object(r,"host_snapshot",return_value=started),patch.object(r,"record",side_effect=record),patch.object(r,"run_fixed",side_effect=child) as run:
            with self.assertRaises(r.h.Refused):r.deploy()
            self.assertEqual(journal,{"step":"preview","outcome":"failed"})
            with self.assertRaises(r.h.Refused):r.deploy()
            run.assert_called_once_with("preview")
    def test_already_complete_is_readonly(self):
        healthy={"release":r.APPROVED_RELEASE["release"],"phase":"completed","health":"healthy"}
        with patch.object(r,"deployment_lock",return_value=contextlib.nullcontext()),patch.object(r,"verify_grant"),patch.object(r,"attempt",return_value={"outcome":"completed"}),patch.object(r,"host_snapshot",return_value=healthy),patch.object(r,"record") as record,patch.object(r,"run_fixed") as run:
            self.assertEqual(r.deploy()["result"],"already_healthy")
            record.assert_not_called();run.assert_not_called()
    def test_dry_run_no_install(self):
        with patch.object(e.os,"geteuid",return_value=0),patch.object(e.os,"umask"),patch.object(e,"read_control_public_key",return_value="fixture key"),patch.object(e,"verify_consumed_grant"),patch.object(e,"account_exists",side_effect=[True,False]),patch.object(e,"source_payloads",return_value=({k:b"x" for k in e.BUNDLE+e.WRAPPERS},b"{}")),patch.object(e,"present",return_value=False),patch.object(e.h,"check_parents"),patch.object(e.h,"check_dir"),patch.object(e,"ssh_check"),patch.object(e.h,"run",return_value=""),patch.object(e,"install_lib") as install,patch.object(e,"atomic_once") as write,patch.object(e.h,"ensure_dir") as mkdir:
            e.enroll(False)
            install.assert_not_called();write.assert_not_called();mkdir.assert_not_called()
    def test_prior_attempt_terminal_only(self):
        key="fixture key";old_user="infra-ci-iot"
        prior_marker={"version":1,"account":old_user,"key_sha256":hashlib.sha256(key.encode()).hexdigest(),"bundle_sha256":e.PRIOR_MANIFEST_SHA}
        auth=(f'restrict,command="/usr/local/sbin/infra-iot-release-key" {key} {old_user}\n').encode()
        sudo=(f"{old_user} ALL=(root) NOPASSWD: /usr/local/sbin/infra-iot-release-host status, /usr/local/sbin/infra-iot-release-host deploy\n").encode()
        old={"version":1,"release":e.PRIOR_RELEASE,"step":"verify","outcome":"completed"}
        host=(e.SRC/"bin/infra-iot-release-host").read_bytes();wrapper=(e.SRC/"bin/infra-iot-release-key").read_bytes()
        def reads(a):return [auth,json.dumps(prior_marker).encode(),host,wrapper,sudo,json.dumps(a).encode()]
        with patch.object(e,"account_exists",return_value=True),patch.object(e,"private_file",side_effect=reads(old)):
            e.verify_consumed_grant(key)
        for outcome in ("running","unseen"):
            with patch.object(e,"account_exists",return_value=True),patch.object(e,"private_file",side_effect=reads({**old,"outcome":outcome})),self.assertRaises(e.h.Refused):
                e.verify_consumed_grant(key)

    def test_diagnostic_phase_only(self):
        for sample,expected in (({"version":1,"release":r.APPROVED_RELEASE,"phase":"public_starting","secret":"not returned"},{"phase":"public_starting"}),
                                ({"version":1,"release":r.APPROVED_RELEASE,"phase":"unexpected"},None),
                                ({"version":1,"release":{},"phase":"completed"},None)):
            with patch.object(r,"exists",return_value=True),patch.object(r,"exact_file",return_value=json.dumps(sample).encode()):
                self.assertEqual(r.diagnostic(),expected)

    def test_historical_failure_only_exact_allowlist(self):
        journal={"version":1,"release":r.APPROVED_RELEASE,"phase":"rolling_back"}
        for failure,expected in (({"version":1,"phase":"public_starting","category":"TimeoutError"},{"phase":"rolling_back","last_failure":{"phase":"public_starting","category":"TimeoutError"}}),
                                 ({"version":1,"phase":"public_starting","category":"private path"},{"phase":"rolling_back"}),
                                 ({"version":1,"phase":"public_starting","category":"Other","payload":"secret"},{"phase":"rolling_back"})):
            with patch.object(r,"exists",return_value=True),patch.object(r,"exact_file",side_effect=[json.dumps(journal).encode(),json.dumps(failure).encode()]):
                self.assertEqual(r.diagnostic(),expected)
        with patch.object(r,"exists",return_value=True),patch.object(r,"exact_file",return_value=json.dumps({**journal,"release":{}}).encode()):
            self.assertIsNone(r.diagnostic())

    def test_installed_key_and_sudo_match_enroller_exact_lf(self):
        import base64,struct
        name=b"ssh-ed25519"
        raw=struct.pack(">I",len(name))+name+struct.pack(">I",32)+b"k"*32
        key="ssh-ed25519 "+base64.b64encode(raw).decode()
        marker={"key_sha256":hashlib.sha256(key.encode()).hexdigest()}
        auth=e.key_bytes(key);sudo=e.sudoers_bytes()
        self.assertEqual(auth.count(b"\n"),1)
        self.assertEqual(sudo.count(b"\n"),1)
        with patch.object(r,"exact_file",side_effect=[auth,sudo]):
            r.verify_key_and_sudo(marker)
        with patch.object(r,"exact_file",side_effect=[auth.replace(b"\n",b"\\n"),sudo]),self.assertRaises(r.h.Refused):
            r.verify_key_and_sudo(marker)
        with patch.object(r,"exact_file",side_effect=[auth,sudo.replace(b"\n",b"\\n")]),self.assertRaises(r.h.Refused):
            r.verify_key_and_sudo(marker)
