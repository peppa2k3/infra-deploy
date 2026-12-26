#!/usr/bin/env bash
# Disposable GitHub-hosted runner only. Exact staging domain is mapped to loopback
# with a synthetic CA in this runner; never request a real cert or modify real DNS.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo "Disposable CI only"; exit 2; }
repo="$PWD"; work="$(mktemp -d)"; chmod 700 "$work"
host=ecommerce.techreview.io.vn
bash tests/control_proxy_fixture.sh "$host" "$work"
sudo install -d -m 0755 /run/sshd
sudo ssh-keygen -A
if sudo test -f /etc/sudoers.d/runner && sudo test ! -L /etc/sudoers.d/runner; then sudo chmod 0440 /etc/sudoers.d/runner; fi
ssh-keygen -t ed25519 -q -N '' -f "$work/key"
git fetch --quiet --no-tags --depth=1 origin ce023b8611c9ce2a115bf00d14ca1e207268800f
git worktree add --quiet --detach "$work/original" ce023b8611c9ce2a115bf00d14ca1e207268800f
python3 - "$work/policy.json" <<'PY'
import json,sys
p=json.load(open("examples/control/policy.json"))
p["owner_email"]="owner@example.test"
p["proxy"].update(network="control-ci-proxy",resolver="ci")
open(sys.argv[1],"w").write(json.dumps(p))
PY
sudo /usr/bin/python3 -I -B "$work/original/scripts/bootstrap_control.py" --policy "$work/policy.json" --public-key "$work/key.pub" --apply
# Actual old enrollment and journal initialization; synthetic verified-release
# metadata and sentinel containers below are restricted to CI, not a live profile.
printf '%s\n' '{"v":2,"app":"personal-profile","env":"staging","op":"enroll","repo":"profile_personal","template":"profile-pg-v1"}' | sudo /usr/local/sbin/infra-control-host >/dev/null
printf '%s\n' '{"v":2,"app":"personal-profile","env":"staging","op":"status"}' | sudo /usr/local/sbin/infra-control-host >/dev/null
sudo /usr/bin/python3 -I -B - "$repo" <<'PY'
import json,os,sys
from pathlib import Path
os.umask(0o077)
p=Path("/var/lib/infra-control-v2/releases/personal-profile/staging")
r=json.loads((Path(sys.argv[1])/"examples/control/profile.intent.example.json").read_text())[1]
release={k:r[k] for k in ("release","images")}
(p/"state.json").write_text(json.dumps({"current":release,"previous":None,"pending":None})+"\n")
(p/"release.env").write_text("".join("DEPLOY_IMAGE_"+k.upper()+"="+v+"\n" for k,v in sorted(release["images"].items())))
PY
sentinel=ghcr.io/nginx/nginx-unprivileged@sha256:b21a4fb0c5ab736b3f6f6f268d1b99880a1e5b3d45bab58791280ec317aaa25d
project=infra-personal-profile-staging
docker run -d --name "$project-web-1" --network control-ci-proxy --memory 512m --cpus .65 \
  --label com.docker.compose.project="$project" --label com.docker.compose.service=web \
  --label traefik.enable=true --label 'traefik.http.routers.profile-sentinel.rule=Host(`profile.techreview.io.vn`)' \
  --label traefik.http.services.profile-sentinel.loadbalancer.server.port=8080 "$sentinel" >/dev/null
docker run -d --name "$project-db-1" --memory 320m --cpus .4 --label com.docker.compose.project="$project" \
  --label com.docker.compose.service=db --label traefik.enable=false "$sentinel" >/dev/null
snapshot() {
  sudo find /etc/infra-control-v2/apps/personal-profile /var/lib/infra-control-v2/releases/personal-profile -type f \
    -not -name lock -print0 | sudo xargs -0 sha256sum | sort
  docker inspect --format '{{.Id}} {{.State.Running}} {{json .Config.Labels}}' "$project-web-1" "$project-db-1"
  sudo sha256sum /var/lib/infra-ci-control/.ssh/authorized_keys /etc/sudoers.d/infra-ci-control
}
snapshot >"$work/before"
upgrade=(sudo /usr/bin/python3 -I -B "$repo/scripts/upgrade_control_ecommerce.py")
"${upgrade[@]}" | grep 'DRY RUN PASS'
sudo test ! -e /usr/local/lib/infra-control-v2/control_v2/ecommerce.py
if sudo flock /var/lib/infra-control-v2/lock "${upgrade[@]:1}" --apply; then echo "Unexpected upgrade while lock held"; exit 1; fi
"${upgrade[@]}" --apply | grep 'UPGRADE PASS'
"${upgrade[@]}" --apply | grep 'ALREADY UPDATED'
snapshot >"$work/after"; cmp "$work/before" "$work/after"
echo 'PASS: installed exact previous control release -> capacity-gated admin alias upgrade, profile state/credentials/sentinels preserved.'
printf '%s\n' '{"v":2,"app":"ecommerce","env":"staging","op":"enroll","repo":"seo-ecommerce-sales","template":"ecommerce-mongo-v1"}' | sudo /usr/local/sbin/infra-control-host
sudo install -o "$(id -u)" -g "$(id -g)" -m 0600 /etc/infra-control-v2/apps/ecommerce/staging/compose.yml "$work/compose.json"
sudo install -o "$(id -u)" -g "$(id -g)" -m 0600 /etc/infra-control-v2/apps/ecommerce/staging/manifest.json "$work/manifest.json"
sudo install -o "$(id -u)" -g "$(id -g)" -m 0600 /etc/infra-control-v2/apps/ecommerce/staging/runtime.env "$work/runtime.env"
# Actual application images, built from an exact candidate commit; local tags are
# used only for this isolated contract drill. The installed broker accepts GHCR digests.
git clone --quiet https://github.com/peppa2k3/seo-ecommerce-sales.git "$work/app"
git -C "$work/app" checkout --quiet --detach 66c0e5d181b30c37a41658d6f3590ce86ed623e1
docker build -f "$work/app/backend/Dockerfile.staging" -t ecommerce-fixture/backend:a "$work/app"
docker build -f "$work/app/frontend/Dockerfile.staging" -t ecommerce-fixture/web:a "$work/app"
printf '%s\n' 'FROM ecommerce-fixture/backend:a' 'LABEL control.ci.revision=b' | docker build -t ecommerce-fixture/backend:b -
printf '%s\n' 'FROM ecommerce-fixture/web:a' 'LABEL control.ci.revision=b' | docker build -t ecommerce-fixture/web:b -
docker pull "$(python3 -c 'from control_v2.ecommerce import MONGO; print(MONGO)')" >/dev/null
compose=(docker compose --project-name infra-ecommerce-staging --project-directory "$work" -f "$work/compose.json" --env-file "$work/runtime.env")
export INFRA_ROUTE_MARK=disposable-ecommerce
export DEPLOY_IMAGE_WEB="ghcr.io/peppa2k3/seo-ecommerce-sales/web@sha256:$(printf '1%.0s' {1..64})"
export DEPLOY_IMAGE_BACKEND="ghcr.io/peppa2k3/seo-ecommerce-sales/backend@sha256:$(printf '2%.0s' {1..64})"
export DEPLOY_IMAGE_BOOTSTRAP="$DEPLOY_IMAGE_BACKEND"
(umask 077; "${compose[@]}" config --format json >"$work/render.json")
python3 - "$work" <<'PY'
import json,os,sys
from pathlib import Path
from infra_deploy.engine import validate_compose
from infra_deploy.protocol import permitted_release
p=Path(sys.argv[1]); spec=json.loads((p/"manifest.json").read_bytes())
release={"release":"a"*40,"images":{k:os.environ["DEPLOY_IMAGE_"+k.upper()] for k in ("web","backend","bootstrap")}}
permitted_release(release,spec)
validate_compose(json.loads((p/"render.json").read_bytes()),spec,release,"infra-ecommerce-staging")
PY
for revision in a b a; do
  export DEPLOY_IMAGE_WEB="ecommerce-fixture/web:$revision"
  export DEPLOY_IMAGE_BACKEND="ecommerce-fixture/backend:$revision" DEPLOY_IMAGE_BOOTSTRAP="ecommerce-fixture/backend:$revision"
  "${compose[@]}" stop
  if ! "${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 300; then
    # Do not print env/config or logs which might contain credentials.
    "${compose[@]}" ps -a --format '{{.Service}} {{.State}} {{.Health}} {{.ExitCode}}' || true
    for cid in $("${compose[@]}" ps -aq); do docker inspect --format '{{.Name}} OOM={{.State.OOMKilled}} exit={{.State.ExitCode}}' "$cid"; done
    exit 1
  fi
  for i in $(seq 1 45); do curl --noproxy '*' -fsS "https://$host/health" >"$work/health.json" 2>/dev/null && break; sleep 2; done
  python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["ok"] is True' "$work/health.json"
  # HTTPS app/login, no real checkout/customer signup, admin upload via API and
  # upload volume persistence. Secrets and access tokens never leave Python memory.
  python3 - "$work" <<'PY'
import json,sys,urllib.request,urllib.error,struct,zlib
from pathlib import Path
p=Path(sys.argv[1]); env=dict(x.split("=",1) for x in (p/"runtime.env").read_text().splitlines())
origin="https://ecommerce.techreview.io.vn"
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def req(path,data=None,headers=None,expected=200):
    if isinstance(data,dict):
        data=json.dumps(data).encode()
        headers={"Content-Type":"application/json",**(headers or {})}
    try:
        with opener.open(urllib.request.Request(origin+path,data=data,headers=headers or {}),timeout=30) as r:
            assert r.status==expected,(path,r.status)
            return r.read(),r.headers
    except urllib.error.HTTPError as exc:
        if isinstance(expected,tuple) and exc.code in expected:
            return b"",exc.headers
        raise AssertionError(f"{path}: HTTP {exc.code}") from None
body,headers=req("/")
assert len(body)>500 and "noindex" in headers.get("X-Robots-Tag","").lower()
body,_=req("/api/v1/auth/login",{"email":"owner@example.test","password":env["OWNER_PASSWORD"]})
token=json.loads(body)["data"]["accessToken"]
authorization={"Authorization":"Bearer "+token}
req("/api/v1/auth/me",headers=authorization)
req("/api/v1/auth/register",{"email":"fixture@example.test","password":"fixture_password_123","fullName":"Fixture"},expected=(400,403,404,405,409,422,503))
# Valid tiny PNG generated here, not taken from user files.
def chunk(kind,data):
    return struct.pack(">I",len(data))+kind+data+struct.pack(">I",zlib.crc32(kind+data)&0xffffffff)
image=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack(">IIBBBBB",1,1,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0\xff\0\0'))+chunk(b'IEND',b'')
marker=p/"media-url"
if not marker.exists():
    sep=b"infra-ci-boundary"
    mp=b"--"+sep+b'\r\nContent-Disposition: form-data; name="alt"\r\n\r\nCI fixture image\r\n--'+sep+b'\r\nContent-Disposition: form-data; name="file"; filename="fixture.png"\r\nContent-Type: image/png\r\n\r\n'+image+b"\r\n--"+sep+b"--\r\n"
    body,_=req("/api/v1/admin/media",mp,{**authorization,"Content-Type":"multipart/form-data; boundary="+sep.decode()},expected=201)
    marker.write_text(json.loads(body)["data"]["url"])
raw,_=req(marker.read_text())
assert len(raw)>10
PY
  backend="$("${compose[@]}" ps -q backend)"
  # Real Mongo transaction against restricted app user; no URI in argv or logs.
  phase=first; [[ ! -e "$work/txn-seen" ]] || phase=persist
  docker exec "$backend" node --input-type=module -e '
    import mongoose from "mongoose";
    try {
      await mongoose.connect(process.env.MONGODB_URI,{serverSelectionTimeoutMS:5000});
      const db=mongoose.connection.db;
      const c=db.collection("infra_ci_persistence");
      const existing=await c.findOne({_id:"fixture"});
      if (process.argv[1]==="first") {
        if (existing) throw Error("Unexpected preexisting record");
        const session=await mongoose.startSession();
        await session.withTransaction(async()=>{await c.insertOne({_id:"fixture",value:1},{session})});
        await session.endSession();
      } else if (!existing || existing.value!==1) throw Error("Persistence lost");
      let denied=false;
      try { await db.admin().command({usersInfo:1}); } catch(e) { denied=e.code===13; }
      if (!denied) throw Error("App user unexpectedly has Mongo admin privilege");
      await mongoose.disconnect();
    } catch (_) { process.exit(1); }
  ' "$phase"
  touch "$work/txn-seen"
  mongo="$("${compose[@]}" ps -q mongo)"
  docker exec "$mongo" mongosh --quiet --nodb --eval '
    try {
      const c=new Mongo("mongodb://mongo:27017/?directConnection=true&serverSelectionTimeoutMS=3000");
      const r=c.getDB("shop").runCommand({listCollections:1});
      quit(r.ok===0&&r.code===13?0:1);
    } catch(e) {quit(e.code===13?0:1)}
  '
  for name in mongo db_init bootstrap backend web; do
    cid="$("${compose[@]}" ps -aq "$name")"
    [[ -n "$cid" && "$(docker inspect --format '{{.State.OOMKilled}}' "$cid")" == false ]]
  done
done
# Health must fail when the database is down; it must not just be a static 200.
docker stop "$("${compose[@]}" ps -q mongo)" >/dev/null
for i in $(seq 1 15); do
  code="$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 15 "https://$host/health" || true)"
  [[ "$code" == 503 ]] && break
  sleep 1
done
[[ "$code" == 503 ]]
"${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 300
curl --noproxy '*' -fsS "https://$host/health" >/dev/null
snapshot > "$work/final"; cmp "$work/before" "$work/final"
echo 'PASS: authenticated dedicated Mongo replica, staged owner, HTTPS app/API/readiness/admin upload, public write blocked, data and uploads persist A/B/A, profile unchanged.'
