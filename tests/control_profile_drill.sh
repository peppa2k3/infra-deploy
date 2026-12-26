#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo "Disposable CI only"; exit 2; }
work="$(mktemp -d)"; host=profile.example.test
bash tests/control_proxy_fixture.sh "$host" "$work"
git clone --quiet https://github.com/peppa2k3/profile_personal.git "$work/profile"
git -C "$work/profile" checkout --quiet --detach 1002ab66269c7784e0d04e6fd12a4818effb07ec
docker build -t profile-fixture/web:a "$work/profile"
docker build -f "$work/profile/deploy/Dockerfile.migrate" -t profile-fixture/migrate:a "$work/profile"
printf '%s\n' 'FROM profile-fixture/web:a' 'LABEL control.ci.revision=b' | docker build -t profile-fixture/web:b -
printf '%s\n' 'FROM profile-fixture/migrate:a' 'LABEL control.ci.revision=b' | docker build -t profile-fixture/migrate:b -
python3 - "$work" <<'PY'
import json,secrets,sys
from pathlib import Path
from control_v2.model import binding,render,data
from infra_deploy.protocol import manifest
p=json.load(open("examples/control/policy.json"))
p.update(zone="example.test",staging_zone="staging.example.test",owner_email="owner@example.test")
p["aliases"]["personal-profile"]["domain"]="profile.example.test"
p["proxy"].update(network="control-ci-proxy",resolver="ci")
c,m=render(p,binding(p,"personal-profile","profile_personal","profile-pg-v1"));manifest(m)
w=Path(sys.argv[1]);(w/"compose.json").write_bytes(data(c));(w/"manifest.json").write_bytes(data(m))
(w/"runtime.env").write_text("".join(x+"="+secrets.token_hex(32)+"\n" for x in ["DB_ADMIN_PASSWORD","APP_PASSWORD","AUTH_SECRET","OWNER_PASSWORD"]))
PY
compose=(docker compose --project-name infra-personal-profile-staging --project-directory "$work" -f "$work/compose.json" --env-file "$work/runtime.env")
export INFRA_ROUTE_MARK=disposable-local-contract
export DEPLOY_IMAGE_WEB="ghcr.io/peppa2k3/profile_personal/web@sha256:$(printf '0%.0s' {1..64})"
export DEPLOY_IMAGE_MIGRATE="ghcr.io/peppa2k3/profile_personal/migrate@sha256:$(printf '1%.0s' {1..64})"
"${compose[@]}" config --format json > "$work/render.json"
python3 - "$work" <<'PY'
import json,os,sys
from pathlib import Path
from infra_deploy.engine import validate_compose
p=Path(sys.argv[1]);spec=json.loads((p/'manifest.json').read_bytes())
rel={"release":"a"*40,"images":{"web":os.environ["DEPLOY_IMAGE_WEB"],"migrate":os.environ["DEPLOY_IMAGE_MIGRATE"]}}
validate_compose(json.loads((p/'render.json').read_bytes()),spec,rel,"infra-personal-profile-staging")
PY
# The real broker calls compose pull before --pull never. Preload the fixed DB image in this local contract fixture.
docker pull "$(python3 -c 'from control_v2.model import PG; print(PG)')" >/dev/null
# CI contract test uses local copies of both real images; the installed broker only accepts GHCR digests.
for release in a b a; do
  export DEPLOY_IMAGE_WEB=profile-fixture/web:$release DEPLOY_IMAGE_MIGRATE=profile-fixture/migrate:$release
  "${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 240
  for i in $(seq 1 45); do curl --noproxy '*' -fsS "https://$host/health" > "$work/health.json" 2>/dev/null && break; sleep 2; done
  python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["ok"] is True' "$work/health.json"
  db="$("${compose[@]}" ps -q db)"
  sql(){ docker exec "$db" psql -X -v ON_ERROR_STOP=1 -U postgres -d platform -Atc "$1"; }
  [[ "$(sql "select rolsuper from pg_roles where rolname='platform_app'")" == f ]]
  [[ "$(sql 'select email from "user"')" == "owner@example.test" ]]
  if [[ ! -f "$work/inserted" ]]; then
    sql "update profile set name='staging persistence' where id=1" >/dev/null; touch "$work/inserted"
  else
    [[ "$(sql 'select name from profile where id=1')" == "staging persistence" ]]
  fi
done
echo "PASS: actual profile application + migration, restricted DB role, first owner, durable database through A/B/A and trusted local HTTPS."
