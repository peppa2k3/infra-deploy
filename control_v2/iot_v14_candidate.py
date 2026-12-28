"""Fixed v1.4 renderer; no arbitrary caller-provided paths/commands."""
from . import iot_real_candidate as legacy
from .iot_real_release import APPROVED_RELEASE as V13
from .iot_v14_dynsec import BROKER_ENTRYPOINT
from .model import limits
from infra_deploy.protocol import require
import hashlib,re
PROJECT=legacy.PROJECT
DOMAIN=legacy.DOMAIN
BASE=legacy.BASE
CAPS={"mongo":(512,150),"app":(192,150),"mosquitto":(64,100),"provisioner":(64,50)}
PIDS={"mongo":256,"app":128,"mosquitto":64,"provisioner":64}
MEM=832
CPU=450
# Exact published digests filled before reviewed release/push.
RELEASE={"release":"9a9f308a353a87def127580390fe0f0bb2e66462","images":{"app":"ghcr.io/peppa2k3/iot-platform@sha256:8d638ca1f5dd57827d8e063ee6889ed149e879d3628950638a62f3f64668354e","provisioner":"ghcr.io/peppa2k3/iot-platform@sha256:ceb80ef62e2498b38d69ede4f1d114d42f2fae99853138124c2dc81b1c1bdd9d"}}
def compose_plan(p,release,*,public=False):
    require(release==RELEASE,"Unreviewed v1.4 release")
    require(re.fullmatch(r"[0-9a-f]{40}",release["release"]) and set(release["images"])=={"app","provisioner"} and all(re.fullmatch(r"ghcr\.io/peppa2k3/iot-platform@sha256:[0-9a-f]{64}",x) for x in release["images"].values()),"Missing reviewed image digest")
    plan,_=legacy.compose_plan(p,V13,public=public)
    s=plan["services"]; app=s["app"]; broker=s["mosquitto"]
    app.update(limits(*CAPS["app"],PIDS["app"]))
    app["image"]=release["images"]["app"]
    app["environment"].update({"IOT_PROVISION_URL":"http://"+PROJECT+"-provisioner-1:8091",
        "IOT_PROVISION_TOKEN":legacy.secret("IOT_PROVISION_TOKEN"),"IOT_CA_PATH":"/run/iot/ca.crt","DEVICE_IDS":""})
    app["volumes"]=[legacy.mount("mqtt/certs/ca.crt","/run/iot/ca.crt")]
    app["depends_on"]["provisioner"]={"condition":"service_healthy"}
    if public:
        app["labels"][f"traefik.http.middlewares.{PROJECT}.headers.customresponseheaders.X-Infra-Staging-Revision"]=hashlib.sha256(app["image"].encode()).hexdigest()[:24]
    broker["entrypoint"]=BROKER_ENTRYPOINT;broker["command"]=[]
    # Separate immutable config directory; original bind remains unmodified.
    broker["volumes"]=[v for v in broker["volumes"] if not isinstance(v,dict) or v["target"]!="/mosquitto/config"]
    broker["volumes"].append(legacy.mount("v14-mqtt-config","/mosquitto/config"))
    broker["networks"]={"app":{"aliases":[DOMAIN]}}
    if public:broker["networks"]["device_ingress"]={}
    s["provisioner"]={**limits(*CAPS["provisioner"],PIDS["provisioner"]),
       "image":release["images"]["provisioner"],"restart":"unless-stopped","user":"10001:10001",
       "read_only":True,"cap_drop":["ALL"],"networks":["app"],"labels":{"traefik.enable":"false"},
       "environment":{"IOT_PROVISION_TOKEN":legacy.secret("IOT_PROVISION_TOKEN"),
           "IOT_DYNSEC_PASSWORD":legacy.secret("IOT_DYNSEC_PASSWORD"),"IOT_DYNSEC_HOST":DOMAIN,
           "IOT_DYNSEC_PORT":"8883","IOT_DYNSEC_CA":"/run/iot/ca.crt"},
       "volumes":[legacy.mount("mqtt/certs/ca.crt","/run/iot/ca.crt")],
       "depends_on":{"mosquitto":{"condition":"service_healthy"}},
       "healthcheck":{"test":["CMD","wget","-q","-T","22","-O","/dev/null","http://127.0.0.1:8091/health"],
                      "interval":"30s","timeout":"28s","start_period":"60s","retries":3}}
    return plan
