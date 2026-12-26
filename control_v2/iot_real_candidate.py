"""Fixed candidate plan; intentionally NOT registered with the installed v2 broker.

Public MQTT/bind mounts violate the generic broker's security contract. A future
separately-reviewed migration must use this app-specific contract; do not alter
the generic renderer or validation to permit these exceptions.
"""
import hashlib
from .model import limits, policy
from .iot_real_release import APPROVED_RELEASE
from infra_deploy.protocol import manifest, require, permitted_release

BASE = "/etc/infra-control-v2/iot-real"
APP = "iot-platform"
DOMAIN = "iot.techreview.io.vn"
PROJECT = "infra-iot-platform-real-v1"
TEMPLATE = "iot-mqtt-v1"
CAPS = {"mongo": (512,150), "app": (192,200), "mosquitto": (64,100)}
MEM = sum(x[0] for x in CAPS.values())
CPU = sum(x[1] for x in CAPS.values())
MONGO = "docker.io/library/mongo@sha256:2e7d41a1f44c2298ee549ab9be485f1e09fc80864b39d55b2a738d7bd8651208"
MQTT = "docker.io/library/eclipse-mosquitto@sha256:fa12172a051310efe5bcb7a6a11b77bd5faacb82cbacd7742aa758bf024fd8e4"
FILES = ("mosquitto.conf","acl","passwd","ca.crt","server.crt","server.key")
SECRETS = ("MONGO_PASSWORD","MONGO_APP_PASSWORD","MQTT_PASSWORD","JWT_SECRET","ADMIN_PASSWORD")
MQTT_CONFIG_SHA256 = "044403ab5d76b478dfc63034a6764ada757ef565f8028cbe0666cec0d9028d7c"
MQTT_ACL_SHA256 = "54f322107faa63dfcb4bc342b203fa6c2757be40e26e1bfddc63b54161b99021"
MONGO_INIT_SHA256 = "ebec485da0e28fbce4ff4182c6ac63ee04f6e8e8ed0421b233e8c2ef6b1867b0"


def secret(name):
    return "${"+name+":?required}"


def mount(source,target):
    return {"type":"bind","source":BASE+"/"+source,"target":target,"read_only":True,
            "bind":{"create_host_path":False}}


def compose_plan(p, release, *, public=False):
    """Build only fixed Compose data. No side effects, user paths, ports or commands."""
    policy(p)
    require(p["owner"]=="peppa2k3" and p["zone"]=="techreview.io.vn"
            and p["aliases"].get(APP)=={"repo":APP,"template":"web8080-v1","domain":DOMAIN},
            "Expected exact demo policy")
    refs={"app":{"repository":"ghcr.io/peppa2k3/iot-platform","variable":"DEPLOY_IMAGE_APP"}}
    spec=manifest({"version":1,"images":refs,"static_images":{"mongo":MONGO,"mosquitto":MQTT},
        "health_url":"https://"+DOMAIN+"/health","health_timeout":120,"wait_timeout":240,
        "minimum_free_mib":p["min_free_mib"]})
    permitted_release(release,spec)
    def service(name,pids):
        mem,cpu=CAPS[name]
        return {**limits(mem,cpu,pids),"image":release["images"].get(name,spec["static_images"].get(name)),
                "restart":"unless-stopped","networks":["app"],"labels":{"traefik.enable":"false"}}
    mongo={**service("mongo",256),"command":["mongod","--wiredTigerCacheSizeGB","0.25","--maxConns","32"],"environment":{"MONGO_INITDB_ROOT_USERNAME":"iot",
        "MONGO_INITDB_ROOT_PASSWORD":secret("MONGO_PASSWORD"),"MONGO_INITDB_DATABASE":"iot",
        "MONGO_APP_PASSWORD":secret("MONGO_APP_PASSWORD")},
        "volumes":["mongo:/data/db",mount("mongo-init.js","/docker-entrypoint-initdb.d/01-app-user.js")],
        "healthcheck":{"test":["CMD","mongosh","--quiet","--eval","db.adminCommand('ping')"],
                       "interval":"15s","timeout":"10s","retries":10}}
    broker={**service("mosquitto",64),"user":"1883:1883","read_only":True,"cap_drop":["ALL"],"entrypoint":["/usr/sbin/mosquitto"],
        "command":["-c","/mosquitto/config/mosquitto.conf"],"volumes":["mqtt:/mosquitto/data"]+
        [mount("mqtt/config","/mosquitto/config")] + [mount("mqtt/certs/"+f,"/mosquitto/certs/"+f) for f in FILES[3:]],
        "environment":{"MQTT_PASSWORD":secret("MQTT_PASSWORD"),"MQTT_HOST":DOMAIN},
        "healthcheck":{"test":["CMD-SHELL",'''set -eu; umask 077; conf=$$(mktemp -d /dev/shm/mqtt-health.XXXXXX); trap 'rm -rf "$$conf"' EXIT; printf '%s\\n' '-u backend' "-P $$MQTT_PASSWORD" > "$$conf/mosquitto_sub"; XDG_CONFIG_HOME="$$conf" mosquitto_sub -t '$$SYS/broker/uptime' -C 1 -W 5'''],
                       "interval":"20s","timeout":"8s","retries":5}}
    app={**service("app",128),"user":"1000:1000","read_only":True,"cap_drop":["ALL"],
        "environment":{"REAL_DEPLOYMENT":"true","SITE_ORIGIN":"https://"+DOMAIN,"COOKIE_SECURE":"true",
        "PORT":"8080","MONGO_HOST":"mongo","MONGO_PORT":"27017","MONGO_DB":"iot","MONGO_USER":"iot_app",
        "MONGO_PASSWORD":secret("MONGO_APP_PASSWORD"),"MQTT_URL":"mqtt://mosquitto:1883",
        "MQTT_PASSWORD":secret("MQTT_PASSWORD"),"JWT_SECRET":secret("JWT_SECRET"),
        "ADMIN_USER":"iot-admin","ADMIN_PASSWORD":secret("ADMIN_PASSWORD"),"PC_CONTROL_ENABLED":"false",
        "NODE_OPTIONS":"--max-old-space-size=96"},
        "depends_on":{k:{"condition":"service_healthy"} for k in ("mongo","mosquitto")},
        "healthcheck":{"test":["CMD","node","-e","fetch('http://127.0.0.1:8080/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"],
                       "interval":"15s","timeout":"5s","retries":10}}
    if release == APPROVED_RELEASE:
        # Exact globally unique Compose container names, registered on the
        # private network. Generic mongo/mosquitto aliases on the shared
        # Traefik network must NEVER select an unrelated backend.
        app["environment"]["MONGO_HOST"]=PROJECT+"-mongo-1"
        app["environment"]["MQTT_URL"]="mqtt://"+PROJECT+"-mosquitto-1:1883"
    networks={"app":{"internal":True}}
    if public:
        # Deliberately a different project namespace: never adopt the demo.
        # Only the root-only migration transaction may activate this plan.
        proxy=p["proxy"]; router=PROJECT
        app["labels"]={"traefik.enable":"true","traefik.docker.network":proxy["network"],
            f"traefik.http.routers.{router}.rule":f"Host(`{DOMAIN}`)",
            f"traefik.http.routers.{router}.entrypoints":proxy["entrypoint"],
            f"traefik.http.routers.{router}.tls":"true",
            f"traefik.http.routers.{router}.tls.certresolver":proxy["resolver"],
            f"traefik.http.routers.{router}.service":router,
            f"traefik.http.services.{router}.loadbalancer.server.port":"8080",
            f"traefik.http.routers.{router}.middlewares":router,
            f"traefik.http.middlewares.{router}.headers.customresponseheaders.X-Robots-Tag":"noindex, nofollow",
            f"traefik.http.middlewares.{router}.headers.customresponseheaders.X-Infra-Staging-Revision": hashlib.sha256(release["images"]["app"].encode()).hexdigest()[:24]}
        app["networks"].append("proxy")
        networks["proxy"]={"external":True,"name":proxy["network"]}
        # Separate ingress bridge for broker; no 1883 host mapping.
        networks["device_ingress"]={}
        broker["networks"].append("device_ingress")
        broker["ports"]=["8883:8883"]
    return {"services":{"mongo":mongo,"mosquitto":broker,"app":app},
            "networks":networks,"volumes":{"mongo":{},"mqtt":{}}},spec
