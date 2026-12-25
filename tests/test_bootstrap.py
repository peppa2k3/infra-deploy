import base64
import struct
import unittest
from scripts.bootstrap_pilot import (
    Refused, public_key, authorized_line, sudoers_line, validate_port,
    check_ssh, config_files, CONFIG, check_engine_version
)
from infra_deploy.protocol import manifest
import json

GOOD_CONFIG = """pubkeyauthentication yes
strictmodes yes
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
authorizedkeyscommand none
trustedusercakeys none
usepam yes
authenticationmethods any
"""
KEY_TYPE = b"ssh-ed25519"
BLOB = struct.pack(">I",len(KEY_TYPE))+KEY_TYPE+struct.pack(">I",32)+b"x"*32
KEY = "ssh-ed25519 "+base64.b64encode(BLOB).decode()


class PilotBootstrapTests(unittest.TestCase):
    def test_public_key_canonical_and_comment_ignored(self):
        self.assertEqual(public_key((KEY+" user comment quote\n").encode()),KEY)
        text=authorized_line(KEY).decode()
        self.assertEqual(text, f'restrict,command="/usr/local/sbin/infra-deploy-key pilot staging" {KEY} infra-ci-pilot\n')
        self.assertEqual(sudoers_line().decode(),
                         "infra-ci-pilot ALL=(root) NOPASSWD: /usr/local/sbin/infra-deploy-host pilot staging\n")

    def test_reject_private_and_malformed(self):
        for data in (b"-----BEGIN OPENSSH PRIVATE KEY-----",b"ssh-ed25519 abc",
                     (KEY+"\n"+KEY).encode(), b"x"*4097,
                     b"ssh-rsa "+base64.b64encode(BLOB), (KEY+"\ncommand=x").encode()):
            with self.subTest(data=data[:20]), self.assertRaises(Refused):
                public_key(data)

    def test_engine_loopback_guard(self):
        for good in ("28.0.0", "28.5.2", "29.1.0", "28.0.0+vendor"):
            with self.subTest(version=good):
                check_engine_version(good)
        for bad in ("27.5.1", "28.0.0-rc.1", "unknown", "", "Docker Compose v5.0.1"):
            with self.subTest(version=bad), self.assertRaises(Refused):
                check_engine_version(bad)

    def test_port_bounds(self):
        self.assertEqual(validate_port(19081),19081)
        for port in (True,22,443,65536,0,30000):
            with self.assertRaises(Refused):
                validate_port(port)

    def test_ssh_preflight(self):
        check_ssh(GOOD_CONFIG)
        for replace in (("strictmodes yes","strictmodes no"),
                        ("trustedusercakeys none","trustedusercakeys /etc/ssh/ca"),
                        ("authorizedkeyscommand none","authorizedkeyscommand /bin/test"),
                        ("usepam yes","usepam no"),
                        ("authenticationmethods any","authenticationmethods publickey,password"),
                        ("authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2","authorizedkeysfile /etc/keys/%u"),
                        ("pubkeyauthentication yes","pubkeyauthentication no")):
            with self.subTest(replace=replace), self.assertRaises(Refused):
                check_ssh(GOOD_CONFIG.replace(*replace))

    def test_config_is_loopback_only(self):
        files=config_files(19082)
        spec,mode=files[CONFIG/"manifest.json"]
        self.assertEqual(manifest(json.loads(spec))["health_url"],"http://127.0.0.1:19082/")
        self.assertEqual(files[CONFIG/"runtime.env"],(b"PILOT_PORT=19082\n",0o600))
        self.assertIn(b"127.0.0.1:",files[CONFIG/"compose.yml"][0])
        self.assertNotIn(b"traefik.enable",files[CONFIG/"compose.yml"][0])
