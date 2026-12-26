import copy
import json
import unittest
from unittest.mock import patch
from scripts import provision_iot_device as d

CID="a"*64; SHORT=CID[:12]; ID="sha256:"+"b"*64

def fixture():
    mounts=[{"Type":"bind","Source":str(d.base.CONF),"Destination":"/mosquitto/config","RW":False}]
    for name in ("ca.crt","server.crt","server.key"):
        mounts.append({"Type":"bind","Source":str(d.base.CERTS/name),"Destination":"/mosquitto/certs/"+name,"RW":False})
    mounts += [{"Type":"volume","Name":d.PROJECT+"_mqtt","Destination":"/mosquitto/data","RW":True},
               {"Type":"volume","Name":"c"*64,"Destination":"/mosquitto/log","RW":True}]
    return [CID,"/"+d.PROJECT+"-mosquitto-1",d.IMAGE,ID,
            {"com.docker.compose.project":d.PROJECT,"com.docker.compose.service":"mosquitto"},
            True,"healthy",False,True,mounts]

class Enrollment(unittest.TestCase):
    def verify(self,v,local=ID):
        def run(args,*_):
            if args[0]=="ps":return SHORT
            if args[:2]==["image","inspect"]:return local
            return "\n".join(json.dumps(x) for x in v)
        with patch.object(d,"run",side_effect=run):
            return d.running_broker()
    def test_canonical_exact_running_broker(self):
        self.assertEqual(self.verify(fixture()),SHORT)
    def test_wrong_image_and_image_id(self):
        for value in ("eclipse-mosquitto:latest","eclipse-mosquitto:2@sha256:fa12172a051310efe5bcb7a6a11b77bd5faacb82cbacd7742aa758bf024fd8e4","other"):
            v=fixture();v[2]=value
            with self.assertRaises(d.base.ProvisionError):self.verify(v)
        with self.assertRaises(d.base.ProvisionError):self.verify(fixture(),local="sha256:"+"f"*64)
    def test_wrong_mount_identity_permissions_and_labels(self):
        for change in (lambda v:v[9][0].update(RW=True),lambda v:v[9][0].update(Source="/tmp/unapproved"),
                       lambda v:v[9][0].update(Type="volume"),lambda v:v[9].append(copy.deepcopy(v[9][0])),
                       lambda v:v[9][-2].update(Name="another-volume"),lambda v:v[4].update({"com.docker.compose.project":"other"}),
                       lambda v:v.__setitem__(6,"unhealthy"),lambda v:v.__setitem__(7,True)):
            v=fixture();change(v)
            with self.assertRaises(d.base.ProvisionError):self.verify(v)

if __name__=="__main__":unittest.main()
