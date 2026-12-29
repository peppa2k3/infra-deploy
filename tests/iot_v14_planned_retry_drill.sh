#!/usr/bin/env bash
# Disposable GitHub-hosted runner only. Performs actual synthetic Docker host migration.
set -Eeuo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || exit 2
scenario=planned-retry
repo="$PWD"
fixture=$(mktemp -d)
chmod 700 "$fixture"
[[ ! -e /etc/infra-control-v2 && ! -e /var/lib/infra-control-v2 ]]
old="$fixture/infra-v13"
app="$fixture/iot-app"
hotfix="$fixture/infra-v13-device-hotfix"
# No untrusted branch executes: all old and application sources immutable.
git clone --quiet --no-checkout https://github.com/peppa2k3/infra-deploy.git "$old"
git -C "$old" checkout --quiet --detach b885cad2df4689cd6d32a81e32606ec8832ec9df
git clone --quiet --no-checkout https://github.com/peppa2k3/iot-platform.git "$app"
git -C "$app" checkout --quiet --detach 9a9f308a353a87def127580390fe0f0bb2e66462
git clone --quiet --no-checkout https://github.com/peppa2k3/infra-deploy.git "$hotfix"
git -C "$hotfix" checkout --quiet --detach 39a3fec217f71a4c96ee93a049a24719ab1d6f3f
# Use the existing proven *actual* v1.3 migration drill from its pinned source.
# Stop just before its intentional final fallback to demo.
python3 - "$old" "$fixture/establish-v13.sh" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])/"tests/iot_real_cutover_drill.sh"
text=p.read_text()
marker='sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --rollback --apply\n'
assert text.count(marker)==2
# Keep the actual old generated SSH key and fixture host artifacts in a
# known private directory without altering any production logic.
old='repo="$PWD";work="$(mktemp -d)"'
new='repo="$PWD";work="$(dirname "$0")/v13-work";mkdir -m 700 "$work"'
assert text.count(old)==1
text=text.replace(old,new,1)
Path(sys.argv[2]).write_text(text.split(marker,1)[0]+'echo "PASS: pinned v1.3 real stack retained for v1.4 fixture"\n')
PY
(cd "$old" && bash "$fixture/establish-v13.sh" success)
# Establish a legacy device using the existing root-only CLI; never print credentials.
export TEST_DEVICE_PASSWORD="$(openssl rand -hex 32)"
printf '%s\n' "$TEST_DEVICE_PASSWORD" | sudo /usr/bin/python3 -I -B "$hotfix/scripts/provision_iot_device.py" add-device legacy-ci-01 --password-stdin --apply
umask 077
sudo /usr/bin/python3 - "$old" <<'PY' > "$fixture/admin.json"
import sys,json
sys.path.insert(0,sys.argv[1])
from scripts.provision_real_iot import ROOT,parse_runtime
values=parse_runtime((ROOT/"runtime.env").read_bytes())
print(json.dumps({"admin":values["ADMIN_PASSWORD"]}))
PY
python3 - "$fixture" <<'PY'
import os,json,sys
from pathlib import Path
dir=Path(sys.argv[1]);data=json.loads((dir/"admin.json").read_text());data["device"]=os.environ["TEST_DEVICE_PASSWORD"]
(dir/"creds.json").write_text(json.dumps(data))
(dir/"admin.json").unlink()
PY
unset TEST_DEVICE_PASSWORD
sudo /usr/bin/python3 -I -B "$old/scripts/provision_real_iot.py" export-ca > "$fixture/mqtt-ca.crt"
root=/etc/infra-control-v2/iot-real
snapshot(){
  sudo sha256sum "$root/runtime.env" "$root/runtime.sha256" "$root/mqtt/config/passwd" "$root/mqtt/certs/ca.crt" "$root/mqtt/certs/server.crt" "$root/mqtt/certs/server.key"
}
snapshot > "$fixture/old-material"
profile_ids="$(docker ps -aq --filter label=com.docker.compose.project=infra-personal-profile-staging | sort)"
mongo_id="$(docker inspect --format '{{.Id}}' infra-iot-platform-real-v1-mongo-1)"
profile_marker="$(curl --noproxy '*' -fsS -D - -o /dev/null https://profile.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')"
old_marker="$(curl --noproxy '*' -fsS -D - -o /dev/null https://iot.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')"
[[ -n "$profile_ids" && -n "$old_marker" && -n "$profile_marker" ]]
export NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/infra-iot-fixture.crt
npm --prefix "$app/backend" ci --no-audit --no-fund
npm --prefix "$app/web" ci --no-audit --no-fund
export CHROMIUM_PATH="$(command -v google-chrome-stable || command -v google-chrome || true)"
if [[ -z "$CHROMIUM_PATH" ]]; then
  (cd "$app/web" && npx playwright install --with-deps chromium)
fi
node "$repo/tests/iot_v14_migration_fixture.mjs" baseline "$fixture" "$app"
# The v1.4 transaction is invoked below by the actual root-only entrypoint.
# Preview and the pre-commit rollback injection both invoke the exact reviewed
# production wrapper; only the fixture overrides one verification method.
sudo /usr/bin/python3 -I -B "$repo/scripts/migrate_iot_v14.py"
[[ ! -e "$root/v14-state.json" ]]
# Start with exact old predecessor and inject only the planned capacity refusal
# AFTER actual pinned image pulls and provenance verification, before staging any
# v1.4 environment/Compose/config/dynamic security state.
sudo /usr/bin/python3 -I -B - "$repo" <<'PYFAIL'
import sys
sys.path.insert(0,sys.argv[1])
from scripts import migrate_iot_v14 as m
original=m.Ops.verify_staged_images
def inject(self):
    images=original(self)
    assert len(images)==2 and images[0]!=images[1]
    print("FIXTURE: both pinned images verified; inject planned refusal before artifacts",flush=True)
    raise m.h.Refused("fixture-only planned resource refusal")
m.Ops.verify_staged_images=inject
sys.argv=["migrate_iot_v14.py","--apply"]
try:m.main()
except SystemExit as ex:assert ex.code==1
else:raise AssertionError("Injected failure unexpectedly committed")
PYFAIL
sudo /usr/bin/python3 -I -B - "$repo" <<'PYCHECK'
import sys,json
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from scripts import migrate_iot_v14 as m
state=json.loads(m.STATE.read_text())
failure=json.loads(m.FAILURE.read_text())
assert state["phase"]=="rolled_back" and state["env_sha"] is None
assert failure=={"version":1,"phase":"planned","category":"Refused"},failure
assert not any(m.exists(p) for p in (m.ENV,m.PRIVATE,m.PUBLIC,m.CONF))
assert not m.exists(Path(state["mqtt_volume"])/m.dyn.FILENAME)
print("PASS: actual planned refusal rolled back; no staged or dynamic credential artifacts")
PYCHECK
[[ "$(docker inspect --format '{{.Config.Image}}' infra-iot-platform-real-v1-app-1)" == "ghcr.io/peppa2k3/iot-platform@sha256:761e9e07df47b4b2c4e4683785b233bb861d729134cbf4e3923ca8fcc0a097a2" ]]
[[ -z "$(docker ps -aq --filter label=com.docker.compose.project=infra-iot-platform-real-v1 --filter label=com.docker.compose.service=provisioner)" ]]
[[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://iot.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$old_marker" ]]
node "$repo/tests/iot_v14_migration_fixture.mjs" rollback "$fixture" "$app"
snapshot > "$fixture/rollback-material"
cmp "$fixture/old-material" "$fixture/rollback-material"
# Retry uses the exact reviewed root-only entry point, no re-enrollment or SSH
# grant changes, no fixture overrides to production state/capacity/verification.
sudo sha256sum "$root/v14-state.json" "$root/v14-last-failure.json" > "$fixture/failed-journal-sha"
sudo /usr/bin/python3 -I -B "$repo/scripts/retry_iot_v14_planned.py"
sudo sha256sum "$root/v14-state.json" "$root/v14-last-failure.json" > "$fixture/preview-journal-sha"
cmp "$fixture/failed-journal-sha" "$fixture/preview-journal-sha"
# Reproduce the real VPS: first retry failed again in planned stage, with
# no artifacts. A second retry must archive a fresh record, never overwrite.
sudo /usr/bin/python3 -I -B - "$repo" <<'PYSECOND'
import sys
sys.path.insert(0,sys.argv[1])
from scripts import migrate_iot_v14 as m,retry_iot_v14_planned as retry
def refuse_again(self,j):
    self.verify_staged_images()
    raise m.h.Refused("fixture-only second planned resource refusal")
m.Ops.stage=refuse_again
sys.argv=["retry_iot_v14_planned.py","--apply"]
try:retry.main()
except SystemExit as ex:assert ex.code==1
else:raise AssertionError("Second planned failure unexpectedly committed")
PYSECOND
sudo sha256sum "$root/v14-state.json" "$root/v14-last-failure.json" > "$fixture/second-journal-sha"
cmp "$fixture/failed-journal-sha" "$fixture/second-journal-sha"
sudo /usr/bin/python3 -I -B "$repo/scripts/retry_iot_v14_planned.py" --apply
[[ "$(sudo /usr/bin/python3 -I -B -c 'import json; print(json.load(open("/etc/infra-control-v2/iot-real/v14-state.json"))["phase"])')" == completed ]]
sudo /usr/bin/python3 -I -B "$repo/scripts/migrate_iot_v14.py" --status
[[ "$(docker inspect --format '{{.State.Health.Status}}' infra-iot-platform-real-v1-provisioner-1)" == healthy ]]
sudo /usr/bin/python3 -I -B - "$fixture/failed-journal-sha" <<'PYARCHIVE'
from pathlib import Path
import hashlib,sys
root=Path("/etc/infra-control-v2/iot-real")
archives=list(root.glob("v14-retry-archive-*"))
assert len(archives)==2
for archive in archives:
    for line in Path(sys.argv[1]).read_text().splitlines():
        digest,filename=line.split(maxsplit=1)
        old=archive/Path(filename).name
        assert hashlib.sha256(old.read_bytes()).hexdigest()==digest
print("PASS: both exact failed journals archived before rearm")
PYARCHIVE
node "$repo/tests/iot_v14_migration_fixture.mjs" managed "$fixture" "$app"
# Retrying again must refuse after public commit; no static credential revival.
if sudo /usr/bin/python3 -I -B "$repo/scripts/retry_iot_v14_planned.py" --apply; then
  echo "Unexpected second migration retry"; exit 1
fi
[[ "$(sudo /usr/bin/python3 -I -B -c 'import json; print(json.load(open("/etc/infra-control-v2/iot-real/v14-state.json"))["phase"])')" == completed ]]
snapshot > "$fixture/new-material"
cmp "$fixture/old-material" "$fixture/new-material"
[[ "$(docker inspect --format '{{.Id}}' infra-iot-platform-real-v1-mongo-1)" == "$mongo_id" ]]
[[ "$(docker ps -aq --filter label=com.docker.compose.project=infra-personal-profile-staging | sort)" == "$profile_ids" ]]
[[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://profile.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$profile_marker" ]]
docker volume inspect infra-iot-platform-real-v1_mongo infra-iot-platform-real-v1_mqtt >/dev/null
curl --noproxy '*' -fsS https://iot.techreview.io.vn/health | python3 -c 'import json,sys;assert json.load(sys.stdin)=={"mongo":True,"mqtt":True,"credentials":True}'
echo "PASS: exact planned refusal, preview, archival, one reviewed retry, owner UI+TLS, second retry denied, original data and profile intact; no real devices/VPS"
