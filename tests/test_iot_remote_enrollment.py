import base64
import hashlib
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch
from scripts import enroll_iot_remote as e


class EnrollmentTests(unittest.TestCase):
    @staticmethod
    def fixture_key():
        name = b"ssh-ed25519"
        blob = struct.pack(">I", len(name)) + name + struct.pack(">I", 32) + b"x" * 32
        return b"ssh-ed25519 " + base64.b64encode(blob)

    def test_old_key_marker_exact(self):
        raw = self.fixture_key()
        marker = json.dumps({"v": 2, "account": e.OLD_USER, "policy_sha256": "x",
                             "public_key_sha256": hashlib.sha256(raw).hexdigest()}).encode()
        with patch.object(e, "private_file", side_effect=[e.OLD_PREFIX + raw + e.OLD_SUFFIX, marker]):
            self.assertEqual(e.read_control_public_key(), raw.decode())
        for keyline in (
            b"ssh-ed25519 " + raw + b"\n",
            e.OLD_PREFIX + raw + e.OLD_SUFFIX + b"extra\n",
            e.OLD_PREFIX + raw + b" wrong-user\n",
        ):
            with patch.object(e, "private_file", return_value=keyline), self.assertRaises(e.h.Refused):
                e.read_control_public_key()
        with patch.object(e, "private_file", side_effect=[e.OLD_PREFIX + raw + e.OLD_SUFFIX, b"{}"]), self.assertRaises(e.h.Refused):
            e.read_control_public_key()

    def test_exact_sudo_rules(self):
        ok = f"(root) NOPASSWD: {e.HOST} status, {e.HOST} deploy"
        self.assertTrue(e.sole_sudo_rules(ok))
        for bad in (f"(root) NOPASSWD: {e.HOST}", f"(root) NOPASSWD: {e.HOST} *",
                    ok + "\n(ALL) ALL", ok + ", /usr/bin/docker", ""):
            self.assertFalse(e.sole_sudo_rules(bad))

    def test_manifest(self):
        files, raw = e.source_payloads()
        self.assertEqual(set(files), set(e.BUNDLE + e.WRAPPERS))
        self.assertEqual(set(json.loads(raw)), set(files))
        self.assertNotIn("scripts/enroll_iot_remote.py", e.expected_lib(files, raw))
        self.assertIn("bin/infra-control-host", e.expected_lib(files, raw))

    def test_apply_requires_explicit_approval(self):
        with self.assertRaises(e.h.Refused):
            e.enroll(True)

    def test_dry_run_no_install(self):
        def fake_run(args):
            return ""
        with patch.object(e.os, "geteuid", return_value=0), patch.object(e.os, "umask"), \
             patch.object(e, "read_control_public_key", return_value=self.fixture_key().decode()), \
             patch.object(e, "account_exists", side_effect=[True, False]), \
             patch.object(e, "present", return_value=False), \
             patch.object(e.h, "check_parents"), patch.object(e.h, "check_dir"), \
             patch.object(e, "ssh_check"), patch.object(e.h, "run", side_effect=fake_run), \
             patch.object(e, "install_lib") as install, patch.object(e, "atomic_once") as write, \
             patch.object(e.h, "ensure_dir") as mkdir:
            e.enroll(False)
            install.assert_not_called()
            write.assert_not_called()
            mkdir.assert_not_called()


if __name__ == "__main__":
    unittest.main()
