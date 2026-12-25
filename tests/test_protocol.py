import copy
import unittest
from infra_deploy.protocol import *

REPO = "ghcr.io/owner/project/web"
REF = REPO + "@sha256:" + "a"*64
SPEC = {"version":1,"images":{"web":{"repository":REPO,"variable":"DEPLOY_IMAGE_WEB"}},
        "static_images":{}, "health_url":"https://example.com/health","health_timeout":5,
        "wait_timeout":10,"minimum_free_mib":512}
REL = {"release":"1"*40,"images":{"web":REF}}
REQ = {"version":1,"app":"portal","environment":"staging","operation":"deploy",**REL}


class ProtocolTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(target("portal","staging"),"infra-portal-staging")
        self.assertEqual(request(REQ,"portal","staging"),REQ)
        self.assertEqual(permitted_release(REL,manifest(SPEC)),REL)

    def test_target_traversal(self):
        for app in ("../x","x;whoami","-bad","a/b","a"*25,"A"):
            with self.subTest(app=app), self.assertRaises(Rejected):
                target(app,"staging")
        with self.assertRaises(Rejected):
            request(REQ,"portal","production")

    def test_request_shape(self):
        for modified in ({**REQ,"command":"id"},{**REQ,"version":True},{**REQ,"operation":"shell"},
                         {**REQ,"release":"latest"},{**REQ,"images":[]},
                         {**REQ,"images":{"web":"ghcr.io/owner/project/web:latest"}}):
            with self.subTest(value=modified), self.assertRaises(Rejected):
                request(modified,"portal","staging")

    def test_unauthorized_image(self):
        for images in ({},{"web":REF,"other":REF},{"web":"ghcr.io/other/project/web@sha256:"+"a"*64},
                       {"web":REF+";id"},{"web":REF.replace("sha256:", "sha512:")}):
            with self.subTest(images=images), self.assertRaises(Rejected):
                permitted_release({"release":"1"*40,"images":images},SPEC)

    def test_duplicate_and_oversized_json(self):
        for value in (b'{"app":"a","app":"b"}', b"x"*(MAX_REQUEST+1), b"[", b"\xff"):
            with self.assertRaises(Rejected):
                decode(value)

    def test_bad_manifest(self):
        for changes in ({"health_url":"http://remote.example/health"},{"health_url":"https://user:pass@host/"},
                        {"wait_timeout":301},{"minimum_free_mib":0},
                        {"images":{"web":{"repository":REPO,"variable":"PATH"}}},
                        {"static_images":{"web":REF}},{"health_timeout":True}):
            with self.subTest(changes=changes), self.assertRaises(Rejected):
                manifest({**SPEC,**changes})

    def test_rollback_status(self):
        for operation in ("rollback","status"):
            r={"version":1,"app":"portal","environment":"staging","operation":operation}
            self.assertEqual(request(r,"portal","staging"),r)
            with self.assertRaises(Rejected):
                request({**r,"images":{}}, "portal","staging")
