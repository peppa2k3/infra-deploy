"""Additive, explicit ecommerce staging catalog entry. Legacy template bytes are unchanged."""
import math
import re
from . import model as base
from infra_deploy.protocol import require, target

KIND = "ecommerce-mongo-v1"
ALIAS = "ecommerce"
DOMAIN = "ecommerce.techreview.io.vn"
REPO = "seo-ecommerce-sales"
MONGO = "docker.io/library/mongo@sha256:2e7d41a1f44c2298ee549ab9be485f1e09fc80864b39d55b2a738d7bd8651208"
# Cold-start/restart phase maxima under the enforced stop-before-start contract.
# DB-init and bootstrap MUST complete before API/web are started.
#        Mongo+init     = 768 MiB / 450m
#        Mongo+bootstrap= 832 MiB / 500m
#        Mongo+API+web   =1216 MiB / 650m
TYPES = {**base.TYPES, KIND: (1216, 650)}
PROFILE_STEADY = {"db": 320, "web": 512}
COMMERCE_STEADY = {"mongo": 576, "backend": 320, "web": 320}
MIN_CPU_MILLIS = 2000
ECOMMERCE_BINDING = {"repo": REPO, "template": KIND, "domain": DOMAIN}
ECOMMERCE_QUOTA = (2496, 2200)  # unchanged profile peak + ecommerce phase peak; steady RAM 2048 MiB / 1700m
SECRETS = {
    "web8080-v1": (),
    "profile-pg-v1": ("DB_ADMIN_PASSWORD", "APP_PASSWORD", "AUTH_SECRET", "OWNER_PASSWORD"),
    KIND: ("MONGO_ROOT_PASSWORD", "MONGO_APP_PASSWORD", "MONGO_RS_KEY",
           "JWT_ACCESS_SECRET", "JWT_REFRESH_SECRET", "OWNER_PASSWORD"),
}


def policy(p):
    # The old validator remains authoritative for every original policy field.
    # Only this exact owner/alias/template may request a higher, admin-approved peak budget.
    base.keys(p, "version owner zone staging_zone repo_prefix aliases proxy owner_email max_apps memory_mib cpu_millis reserve_mib min_free_mib")
    aliases = p["aliases"]
    if not isinstance(aliases, dict) or ALIAS not in aliases or aliases.get(ALIAS) != ECOMMERCE_BINDING:
        return base.policy(p)
    require(p["owner"] == "peppa2k3" and p["zone"] == "techreview.io.vn", "Ecommerce is reserved to the approved owner and DNS zone")
    original = {k: v for k, v in aliases.items() if k != ALIAS}
    require(len(aliases) <= 8 and all(v != ECOMMERCE_BINDING for v in original.values()), "Invalid ecommerce alias")
    require(all(isinstance(v, dict) and v.get("repo") != REPO and v.get("domain") != DOMAIN for v in original.values()), "Ecommerce domain/repository already reserved")
    require(type(p["memory_mib"]) is int and type(p["cpu_millis"]) is int and
            (p["memory_mib"], p["cpu_millis"]) == ECOMMERCE_QUOTA,
            "Ecommerce requires the exact measured peak-budget policy")
    base.policy({**p, "aliases": original, "memory_mib": 1536, "cpu_millis": 2000})
    return p


def binding(p, app, repo, template):
    if template == KIND or (app == ALIAS and p["aliases"].get(ALIAS) == ECOMMERCE_BINDING):
        require(template == KIND and app == ALIAS and repo == REPO and
                p["aliases"].get(ALIAS) == ECOMMERCE_BINDING and p["owner"] == "peppa2k3",
                "Ecommerce template requires exact operator-approved alias")
        return {"app": ALIAS, **ECOMMERCE_BINDING}
    return base.binding(p, app, repo, template)


def wire(payload):
    if type(payload) is dict and payload.get("op") == "enroll" and payload.get("template") == KIND:
        base.wire({**payload, "template": "web8080-v1"})
        return payload
    return base.wire(payload)



def live_credit(docker, app, limits):
    """Conservative non-cache memory credit for verified running members only.

    Docker stats reports Linux usage excluding inactive file cache. Round down
    by 8 MiB per service; do not credit unknown, stopped or differently limited
    containers. This avoids counting already used working memory twice.
    """
    credit = 0
    for name, cap in limits.items():
        ids = docker.run(["ps","-q","--filter",f"label=com.docker.compose.project={target(app,'staging')}",
                          "--filter",f"label=com.docker.compose.service={name}"],30).split()
        require(len(ids) <= 1, "Unexpected duplicate managed service")
        if not ids:
            continue
        cid = ids[0]
        require(re.fullmatch(r"[a-f0-9]{12,64}",cid), "Unexpected container identifier")
        actual = docker.run(["inspect","--type","container","--format","{{.HostConfig.Memory}}",cid],30).strip()
        require(actual == str(cap * 1024 * 1024), "Live managed service memory limit differs from reviewed template")
        raw = docker.run(["stats","--no-stream","--format","{{.MemUsage}}",cid],30)
        m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(B|kB|KB|KiB|MB|MiB|GB|GiB)\s*/[^\r\n]+\s*", raw)
        require(m is not None, "Cannot safely measure managed memory use")
        factor = {"B":1,"kB":1000,"KB":1000,"KiB":1024,"MB":1000000,"MiB":1024**2,
                  "GB":1000000000,"GiB":1024**3}[m[2]]
        measured = math.floor(float(m[1]) * factor / 1024**2)
        require(0 <= measured <= cap + 2, "Reported live memory exceeds approved cap")
        credit += max(0,min(cap,measured)-8)
    return credit


def demo_available_required(docker, reserve, include_commerce_credit=False):
    """Reserve the entire new phase peak and unconsumed existing profile steady cap."""
    profile = live_credit(docker,"personal-profile",PROFILE_STEADY)
    own = live_credit(docker,ALIAS,COMMERCE_STEADY) if include_commerce_credit else 0
    needed = TYPES[KIND][0] + sum(PROFILE_STEADY.values()) - profile + reserve
    return max(reserve, needed-own)


# Generate the key from a root-provisioned environment value, pass an unchanging
# path only. Official entrypoint uses root temporarily for volume permissions
# and drops to mongodb for its final process. No shell argv contains the secret.
MONGO_START = ["bash", "-ec", 'umask 077; printf "%s\\n" "$$MONGO_RS_KEY" > /tmp/infra-rs-key; chown mongodb:mongodb /tmp/infra-rs-key; chmod 0400 /tmp/infra-rs-key; exec /usr/local/bin/docker-entrypoint.sh mongod --replSet rs0 --keyFile /tmp/infra-rs-key --bind_ip_all --wiredTigerCacheSizeGB 0.25 --setParameter diagnosticDataCollectionEnabled=false']
MONGO_HELLO = """try {
 const hello = new Mongo('mongodb://127.0.0.1:27017/?directConnection=true&serverSelectionTimeoutMS=2000').getDB('admin').runCommand({hello:1});
 quit(hello.ok === 1 && (hello.isreplicaset === true || hello.setName === 'rs0') ? 0 : 1);
} catch (_) { quit(1); }"""

# Run one time per Compose start, verify existing config, create a minimally
# privileged shop user only if absent, and verify those exact credentials.
# Do not print Mongo exceptions, auth material, or connection URLs.
MONGO_INIT = """const credentials = (user, pass, source) => 'mongodb://' + user + ':' + encodeURIComponent(pass) +
 '@mongo:27017/?authSource=' + source + '&directConnection=true&serverSelectionTimeoutMS=3000';
try {
 const conn = new Mongo(credentials('infra_root', process.env.MONGO_ROOT_PASSWORD, 'admin'));
 const adm = conn.getDB('admin'), shop = conn.getDB('shop');
 let existing;
 try { existing = adm.runCommand({replSetGetConfig:1}); }
 catch (e) { if (e.code !== 94) throw e; }
 if (existing && existing.ok === 0 && existing.code !== 94) throw Error('Replica configuration query failed');
 if (!existing || existing.ok === 0) {
   const out = adm.runCommand({replSetInitiate:{_id:'rs0',members:[{_id:0,host:'mongo:27017'}]}});
   if (out.ok !== 1) throw Error('Replica initialization failed');
 }
 let primary = false;
 for (let i=0; i<80; i++) {
   try {
     const reply = adm.runCommand({hello:1});
     if (reply.setName === 'rs0' && reply.isWritablePrimary) { primary = true; break; }
   } catch (_) {}
   sleep(1000);
 }
 if (!primary) throw Error('Primary not available');
 const conf = adm.runCommand({replSetGetConfig:1}).config;
 if (conf._id !== 'rs0' || conf.members.length !== 1 || conf.members[0].host !== 'mongo:27017') throw Error('Unexpected replica configuration');
 let user = shop.getUser('infra_app');
 if (!user) {
    shop.createUser({user:'infra_app',pwd:process.env.MONGO_APP_PASSWORD,roles:[{role:'readWrite',db:'shop'}]});
    user = shop.getUser('infra_app');
 }
 if (!user || user.roles.length !== 1 || user.roles[0].role !== 'readWrite' || user.roles[0].db !== 'shop') throw Error('Unexpected app privileges');
 const app = new Mongo(credentials('infra_app', process.env.MONGO_APP_PASSWORD, 'shop')).getDB('shop');
 const status = app.runCommand({connectionStatus:1});
 if (status.ok !== 1 || !status.authInfo.authenticatedUsers.some(u=>u.user==='infra_app' && u.db==='shop')) throw Error('App authentication not confirmed');
 quit(0);
} catch (_) { print('Managed replica initialization failed; inspect locally'); quit(1); }"""


def render(p, b):
    if b["template"] != KIND:
        return base.render(p, b)
    require(binding(p, b["app"], b["repo"], b["template"]) == b, "Ecommerce binding mismatch")
    proxy, domain = p["proxy"], b["domain"]
    project = target(b["app"], "staging")
    labels = {
        "traefik.enable": "true", "traefik.docker.network": proxy["network"],
        f"traefik.http.routers.{project}.rule": "Host(" + chr(96) + domain + chr(96) + ")",
        f"traefik.http.routers.{project}.entrypoints": proxy["entrypoint"],
        f"traefik.http.routers.{project}.tls": "true",
        f"traefik.http.routers.{project}.tls.certresolver": proxy["resolver"],
        f"traefik.http.routers.{project}.service": project,
        f"traefik.http.services.{project}.loadbalancer.server.port": "3000",
        f"traefik.http.routers.{project}.middlewares": project,
        f"traefik.http.middlewares.{project}.headers.customresponseheaders.X-Robots-Tag": "noindex, nofollow",
        f"traefik.http.middlewares.{project}.headers.customresponseheaders.X-Infra-Staging-Revision": "${INFRA_ROUTE_MARK:?host marker required}",
    }
    private = {"networks": ["app"], "labels": {"traefik.enable": "false"}}
    uri = "mongodb://infra_app:${MONGO_APP_PASSWORD:?missing}@mongo:27017/shop?replicaSet=rs0&authSource=shop"
    env = {"NODE_ENV":"production", "APP_STAGING_MODE":"true", "PORT":"4000",
           "MONGODB_URI":uri, "SITE_URL":"https://"+domain, "CORS_ORIGINS":"https://"+domain,
           "JWT_ACCESS_SECRET":"${JWT_ACCESS_SECRET:?missing}", "JWT_REFRESH_SECRET":"${JWT_REFRESH_SECRET:?missing}",
           "UPLOAD_DIR":"/data/uploads", "MEDIA_BASE_URL":"/media", "NODE_OPTIONS":"--max-old-space-size=192"}
    mongo = {**base.limits(576,250,128), **private, "image":MONGO,
             "entrypoint": MONGO_START, "command": [],
             "environment":{"MONGO_INITDB_ROOT_USERNAME":"infra_root", "MONGO_INITDB_ROOT_PASSWORD":"${MONGO_ROOT_PASSWORD:?missing}",
                            "MONGO_RS_KEY":"${MONGO_RS_KEY:?missing}"},
             "volumes":["mongo-data:/data/db","mongo-config:/data/configdb"],
             "healthcheck":{"test":["CMD","mongosh","--quiet","--nodb","--eval",MONGO_HELLO],
                            "interval":"20s","timeout":"15s","retries":12,"start_period":"20s"},
             "restart":"unless-stopped"}
    db_init = {**base.limits(192,200,64), **private, "image":MONGO, "entrypoint":["mongosh","--quiet","--nodb","--eval"],
               "command":[MONGO_INIT], "restart":"no", "cap_drop":["ALL"],
               "tmpfs":["/data/db:size=8m","/data/configdb:size=8m"],
               "environment":{"MONGO_ROOT_PASSWORD":"${MONGO_ROOT_PASSWORD:?missing}","MONGO_APP_PASSWORD":"${MONGO_APP_PASSWORD:?missing}",
                              "NODE_OPTIONS":"--max-old-space-size=96"},
               "depends_on":{"mongo":{"condition":"service_healthy"}}}
    bootstrap = {**base.limits(256,250,96), **private, "image":"${DEPLOY_IMAGE_BOOTSTRAP:?digest required}",
                 "command":["node","src/scripts/bootstrap-staging.js"], "restart":"no", "cap_drop":["ALL"],
                 "environment":{**env,"OWNER_EMAIL":p["owner_email"].lower(),"OWNER_PASSWORD":"${OWNER_PASSWORD:?missing}",
                                "NODE_OPTIONS":"--max-old-space-size=160"},
                 "depends_on":{"db_init":{"condition":"service_completed_successfully"}}}
    backend = {**base.limits(320,250,128), **private, "image":"${DEPLOY_IMAGE_BACKEND:?digest required}",
               "environment":env, "volumes":["uploads:/data/uploads"], "cap_drop":["ALL"],"restart":"unless-stopped",
               "depends_on":{"bootstrap":{"condition":"service_completed_successfully"}},
               "healthcheck":{"test":["CMD","node","-e","fetch('http://127.0.0.1:4000/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"],
                              "interval":"10s","timeout":"5s","retries":15,"start_period":"15s"}}
    web = {**base.limits(320,150,128), "image":"${DEPLOY_IMAGE_WEB:?digest required}", "networks":["app","proxy"],
           "labels":labels, "cap_drop":["ALL"], "restart":"unless-stopped",
           "environment":{"NODE_ENV":"production","NODE_OPTIONS":"--max-old-space-size=192", "APP_STAGING_MODE":"true",
                          "API_INTERNAL_URL":"http://backend:4000","NEXT_PUBLIC_SITE_URL":"https://"+domain},
           "depends_on":{"backend":{"condition":"service_healthy"}},
           "healthcheck":{"test":["CMD","node","-e","fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"],
                          "interval":"10s","timeout":"5s","retries":12,"start_period":"10s"}}
    compose = {"services":{"mongo":mongo,"db_init":db_init,"bootstrap":bootstrap,"backend":backend,"web":web},
               "networks":{"app":{"internal":True},"proxy":{"external":True,"name":proxy["network"]}},
               "volumes":{"mongo-data":{},"mongo-config":{},"uploads":{}}}
    repo = "ghcr.io/" + p["owner"] + "/" + b["repo"]
    refs = {"web":{"repository":repo+"/web","variable":"DEPLOY_IMAGE_WEB"},
            "backend":{"repository":repo+"/backend","variable":"DEPLOY_IMAGE_BACKEND"},
            "bootstrap":{"repository":repo+"/backend","variable":"DEPLOY_IMAGE_BOOTSTRAP"}}
    spec = {"version":1,"images":refs,"static_images":{"mongo":MONGO,"db_init":MONGO},
            "health_url":"https://"+domain+"/health","health_timeout":120,"wait_timeout":300,
            "minimum_free_mib":p["min_free_mib"]}
    return compose, spec
