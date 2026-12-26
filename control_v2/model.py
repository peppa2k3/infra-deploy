"""Small data protocol and immutable host-side Compose templates."""
import json
import re
from infra_deploy.protocol import Rejected, require, release_fields, target

PG = "docker.io/library/postgres@sha256:b05ed042e6779f57c6a9b67eb475035c254a7ac8b6dfb1280491aa5bd83da3b8"
TYPES = {"web8080-v1": (192, 250), "profile-pg-v1": (1280, 1550)}  # MiB and millicores, all services included
SLUG = r"[a-z][a-z0-9-]{0,23}"
REPO = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
DOMAIN = r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
SHA = r"[a-f0-9]{40}"
RESERVED = {"pilot", "production", "prod", "control", "infra-control", "traefik"}
ENV = "staging"


def keys(obj, names):
    require(type(obj) is dict and set(obj) == set(names.split()), "Unexpected or missing fields")


def match(value, pattern, message):
    require(type(value) is str and re.fullmatch(pattern, value), message)
    return value


def app_id(app):
    match(app, SLUG, "Invalid app identifier")
    require(app not in RESERVED and not app.endswith("-"), "Reserved or invalid app identifier")
    return app


def repository(name):
    require(type(name) is str and len(name) <= 64, "Invalid repository")
    return match(name, REPO, "Invalid repository")


def hostname(s):
    return match(s, DOMAIN, "Expected canonical lowercase DNS hostname")


def policy(p):
    keys(p, "version owner zone staging_zone repo_prefix aliases proxy owner_email max_apps memory_mib cpu_millis reserve_mib min_free_mib")
    require(type(p["version"]) is int and p["version"] == 2, "Unsupported host policy")
    match(p["owner"], r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?", "Invalid GitHub owner")
    match(p["repo_prefix"], r"(?:[a-z0-9][a-z0-9_-]{0,30})?", "Invalid repo prefix")
    z, sz = hostname(p["zone"]), hostname(p["staging_zone"])
    require(sz.endswith("." + z) and sz.count(".") == z.count(".") + 1, "Dedicated staging DNS suffix required")
    match(p["owner_email"], r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,63}", "Invalid owner email")
    keys(p["proxy"], "container network entrypoint resolver")
    for v in p["proxy"].values():
        match(v, r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", "Invalid proxy policy")
    require(type(p["aliases"]) is dict and len(p["aliases"]) <= 8, "Invalid alias list")
    domains, repos = set(), set()
    for app, v in p["aliases"].items():
        app_id(app); keys(v, "domain repo template")
        d, repo = hostname(v["domain"]), repository(v["repo"])
        require(d.endswith("." + z) and d.count(".") == z.count(".") + 1 and d != sz,
                "Alias must be a single dedicated host under the operator's base zone")
        require(d not in domains and repo not in repos and v["template"] in TYPES, "Invalid or duplicate alias")
        domains.add(d); repos.add(repo)
    for name, low, high in (("max_apps",1,8), ("memory_mib",192,2048), ("cpu_millis",250,2000),
                            ("reserve_mib",384,2048), ("min_free_mib",4096,16384)):
        require(type(p[name]) is int and low <= p[name] <= high, "Host quota outside supported small-VPS range")
    return p


def binding(p, app, repo, template):
    app_id(app); repository(repo)
    require(type(template) is str and template in TYPES, "Unknown template")
    alias = p["aliases"].get(app)
    if alias:
        require((alias["repo"], alias["template"]) == (repo, template), "Binding differs from host-approved alias")
        domain = alias["domain"]
    else:
        require(repo.startswith(p["repo_prefix"]) and repo.replace("_","-") == app,
                "Repository not eligible for this staging name")
        require(all(v["repo"] != repo for v in p["aliases"].values()), "Alias repository already reserved")
        domain = hostname(app + "." + p["staging_zone"])
    return {"app":app, "repo":repo, "template":template, "domain":domain}


def wire(payload):
    require(type(payload) is dict, "Expected JSON object")
    op = payload.get("op")
    common = "v env app op"
    extra = {"enroll":" repo template", "deploy":" expected release images", "status":"", "rollback":" expected to"}
    require(type(op) is str and op in extra, "Unknown operation")
    keys(payload,common + extra[op])
    require(type(payload["v"]) is int and payload["v"] == 2 and payload["env"] == ENV, "Only v2 staging requests accepted")
    app_id(payload["app"])
    if op == "enroll":
        repository(payload["repo"])
        require(type(payload["template"]) is str and payload["template"] in TYPES, "Unknown template")
    if op == "deploy":
        require(payload["expected"] is None or (type(payload["expected"]) is str and re.fullmatch(SHA,payload["expected"])),
                "Invalid expected current SHA")
        release_fields({"release":payload["release"],"images":payload["images"]})
    if op == "rollback":
        match(payload["expected"],SHA,"Invalid expected current SHA")
        match(payload["to"],SHA,"Invalid rollback target")
        require(payload["expected"] != payload["to"], "Rollback target must differ")
    return payload


def limits(mem, cpu, pids):
    return {"mem_limit":f"{mem}m","cpus":cpu/1000,"pids_limit":pids,
            "security_opt":["no-new-privileges:true"],
            "logging":{"driver":"json-file","options":{"max-size":"5m","max-file":"2"}}}


# psql reads secrets from its environment, not command-line args. No credential is printed.
INIT_DB = r"""psql -X -q -v ON_ERROR_STOP=1 <<'END_SQL'
\getenv app_pw APP_PASSWORD
SELECT format('CREATE ROLE platform_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L', :'app_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='platform_app') \gexec
GRANT CONNECT ON DATABASE platform TO platform_app;
GRANT USAGE, CREATE ON SCHEMA public TO platform_app;
END_SQL"""

# PROFILE template contract: image contains pg, npm scripts db:migrate and owner.
# Do not reset an established account on a redeploy, and do not bootstrap a second owner.
OWNER_JS = """import pg from "pg";
import {spawnSync} from "node:child_process";
const db=new pg.Client({connectionString:process.env.DATABASE_URL}); await db.connect();
let rows; try { ({rows}=await db.query('SELECT email FROM "user" LIMIT 2')); } finally { await db.end(); }
if (!rows.length) { const r=spawnSync("npm",["run","owner"],{stdio:"inherit"}); process.exit(r.status ?? 1); }
if (rows.length !== 1 || rows[0].email.toLowerCase() !== process.env.OWNER_EMAIL.toLowerCase()) process.exit(1);
"""
# Use argv, never interpolate operator values in the shell script.
MIGRATE_CMD = ["sh","-ec",'npm run db:migrate && exec node --input-type=module -e "$$1"',"_",OWNER_JS]


def render(p, b):
    """Return root-reviewed configuration; no incoming command, path, label, port or env is accepted."""
    app, repo, kind, domain = (b[k] for k in ("app","repo","template","domain"))
    router = target(app,ENV)
    proxy = p["proxy"]
    nxt = kind == "profile-pg-v1"
    path = "/health" if nxt else "/"
    base = f"ghcr.io/{p['owner']}/{repo}"
    refs = {"web":{"repository":base + ("/web" if nxt else ""),"variable":"DEPLOY_IMAGE_WEB"}}
    static = {}
    host_rule = "Host(" + chr(96) + domain + chr(96) + ")"
    labels = {"traefik.enable":"true","traefik.docker.network":proxy["network"],
              f"traefik.http.routers.{router}.rule":host_rule,
              f"traefik.http.routers.{router}.entrypoints":proxy["entrypoint"],
              f"traefik.http.routers.{router}.tls":"true", f"traefik.http.routers.{router}.tls.certresolver":proxy["resolver"],
              f"traefik.http.routers.{router}.service":router,
              f"traefik.http.services.{router}.loadbalancer.server.port":"3000" if nxt else "8080",
              f"traefik.http.routers.{router}.middlewares":router,
              f"traefik.http.middlewares.{router}.headers.customresponseheaders.X-Robots-Tag":"noindex, nofollow",
              f"traefik.http.middlewares.{router}.headers.customresponseheaders.X-Infra-Staging-Revision":"${INFRA_ROUTE_MARK:?host marker required}"}
    health = (["CMD","node","-e","fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
              if nxt else ["CMD","wget","-qO","/dev/null","http://127.0.0.1:8080/"])
    web = {**limits(512 if nxt else 192,650 if nxt else 250,128),"image":"${DEPLOY_IMAGE_WEB:?digest required}",
           "restart":"unless-stopped","cap_drop":["ALL"],"networks":["app","proxy"] if nxt else ["proxy"],
           "labels":labels,"healthcheck":{"test":health,"interval":"10s","timeout":"5s","retries":12,"start_period":"10s"}}
    compose = {"services":{"web":web},"networks":{"proxy":{"external":True,"name":proxy["network"]}}}
    if nxt:
        refs["migrate"] = {"repository":base+"/migrate","variable":"DEPLOY_IMAGE_MIGRATE"}
        static = {"db":PG,"initdb":PG}
        common = {"DATABASE_URL":"postgres://platform_app:${APP_PASSWORD:?missing}@db:5432/platform",
                  "SITE_URL":"https://"+domain,"OWNER_EMAIL":p["owner_email"].lower(),
                  "BETTER_AUTH_SECRET":"${AUTH_SECRET:?missing}"}
        private = {"networks":["app"],"labels":{"traefik.enable":"false"}}
        db = {**limits(320,400,128),**private,"image":PG,"command":["postgres","-c","shared_buffers=64MB","-c","max_connections=20"],
              "environment":{"POSTGRES_DB":"platform","POSTGRES_USER":"postgres","POSTGRES_PASSWORD":"${DB_ADMIN_PASSWORD:?missing}"},
              "volumes":["data:/var/lib/postgresql/data"],"restart":"unless-stopped",
              "healthcheck":{"test":["CMD","pg_isready","-U","postgres","-d","platform"],"interval":"5s","timeout":"3s","retries":25}}
        init = {**limits(64,100,32),**private,"image":PG,"entrypoint":["/bin/sh","-ec"],"command":[INIT_DB],
                "environment":{"PGHOST":"db","PGDATABASE":"platform","PGUSER":"postgres","PGPASSWORD":"${DB_ADMIN_PASSWORD:?missing}",
                               "APP_PASSWORD":"${APP_PASSWORD:?missing}"},
                "tmpfs":["/var/lib/postgresql/data:size=8m"],"depends_on":{"db":{"condition":"service_healthy"}},"restart":"no"}
        migrate = {**limits(384,400,128),**private,"image":"${DEPLOY_IMAGE_MIGRATE:?digest required}",
                   "environment":{**common,"OWNER_PASSWORD":"${OWNER_PASSWORD:?missing}"},"command":MIGRATE_CMD,"cap_drop":["ALL"],
                   "depends_on":{"initdb":{"condition":"service_completed_successfully"}},"restart":"no"}
        web["environment"] = common
        web["depends_on"] = {"migrate":{"condition":"service_completed_successfully"}}
        compose["services"].update({"db":db,"initdb":init,"migrate":migrate})
        compose["networks"]["app"] = {"internal":True}
        compose["volumes"] = {"data":{}}
    manifest = {"version":1,"images":refs,"static_images":static,"health_url":"https://"+domain+path,
                "health_timeout":120,"wait_timeout":240,"minimum_free_mib":p["min_free_mib"]}
    return compose,manifest


def data(obj):
    return (json.dumps(obj,sort_keys=True,separators=(",",":"))+"\n").encode()
