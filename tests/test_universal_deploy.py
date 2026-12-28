import base64,os,struct,stat,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
from scripts import enroll_universal_deploy as e

def pub(chr=b"x"):
    name=b"ssh-ed25519"
    blob=struct.pack(">I",len(name))+name+struct.pack(">I",32)+chr*32
    return "ssh-ed25519 "+base64.b64encode(blob).decode()

SSH="""pubkeyauthentication yes
strictmodes yes
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
authorizedkeyscommand none
trustedusercakeys none
usepam yes
authenticationmethods any
forcecommand none
"""

class Universal(unittest.TestCase):
    def test_preserve_unrelated_and_idempotent(self):
        old=(pub(b"y")+" existing's comment").encode()
        raw,change=e.merged_keys(old,pub())
        self.assertTrue(change);self.assertTrue(raw.startswith(old+b"\n"))
        self.assertEqual(e.merged_keys(raw,pub()),(raw,False))
        self.assertIn(b"restrict "+pub().encode()+b" ",raw)
    def test_reject_duplicate_or_different_restriction(self):
        exact,_=e.merged_keys(b"",pub())
        for existing in (pub().encode()+b" unrestricted\n",b'command="other shell",restrict '+pub().encode()+b"\n",exact+exact):
            with self.assertRaises(e.h.Refused):e.merged_keys(existing,pub())
    def test_access_patterns(self):
        e.check_access(SSH+"allowusers deploy admin\nallowgroups docker\n",["deploy","docker"])
        for conf in ("denyusers deploy\n","allowusers other\n","denygroups docker\n","allowgroups others\n","allowusers deploy@192.0.2.0/24\n"):
            with self.assertRaises(e.h.Refused):e.check_access(SSH+conf,["deploy","docker"])
    def test_real_local_ownership_and_atomic_preservation(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d);fd=os.open(home,os.O_RDONLY|os.O_DIRECTORY);self.addCleanup(os.close,fd)
            user=types.SimpleNamespace(pw_uid=os.getuid(),pw_gid=os.getgid())
            self.assertTrue(e.install_key(fd,user,pub(),False));self.assertFalse((home/".ssh").exists())
            self.assertTrue(e.install_key(fd,user,pub(),True))
            p=home/".ssh/authorized_keys";first=p.read_bytes()
            self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
            self.assertEqual(p.stat().st_uid,user.pw_uid)
            self.assertFalse(e.install_key(fd,user,pub(),True));self.assertEqual(first,p.read_bytes())
            other=pub(b"y").encode()+b" old"
            p.write_bytes(other+b"\n"+first)
            self.assertFalse(e.install_key(fd,user,pub(),False));self.assertEqual(p.read_bytes(),other+b"\n"+first)
            self.assertTrue(e.install_key(fd,user,pub(b"z"),True));self.assertTrue(p.read_bytes().startswith(other+b"\n"+first))
    def test_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d);user=types.SimpleNamespace(pw_uid=os.getuid(),pw_gid=os.getgid())
            (home/".ssh").mkdir(mode=0o700);s=home/".ssh/authorized_keys"
            other=home/"untouched";other.write_bytes(b"existing")
            s.symlink_to(other)
            fd=os.open(home,os.O_RDONLY|os.O_DIRECTORY);self.addCleanup(os.close,fd)
            with self.assertRaises(OSError):e.install_key(fd,user,pub(),True)
            self.assertEqual(other.read_bytes(),b"existing")
    def test_explicit_approval(self):
        with patch.object(e.os,"geteuid",return_value=0),self.assertRaises(e.h.Refused):e.enroll(True)

if __name__=="__main__":unittest.main()
