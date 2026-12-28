#!/usr/bin/env bash
# Disposable GitHub-hosted runner only. Performs actual synthetic Docker host migration.
set -Eeuo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || exit 2
[[ "${1:-}" == success || "${1:-}" == rollback ]] || exit 2
scenario="$1"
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
(cd "$old" && bash "$fixture/establish-v13.sh" remote-dns-upgrade)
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
if [[ -z "$CHROMIUM_PATH" && "$scenario" == success ]]; then
  (cd "$app/web" && npx playwright install --with-deps chromium)
fi
node "$repo/tests/iot_v14_migration_fixture.mjs" baseline "$fixture" "$app"
# The v1.4 transaction is invoked below by the actual root-only entrypoint.
# Preview and the pre-commit rollback injection both invoke the exact reviewed
# production wrapper; only the fixture overrides one verification method.
sudo /usr/bin/python3 -I -B "$repo/scripts/migrate_iot_v14.py"
[[ ! -e "$root/v14-state.json" ]]
if [[ "$scenario" == rollback ]]; then
  sudo /usr/bin/python3 -I -B - "$repo" <<'PYFAIL'
import subprocess,sys
sys.path.insert(0,sys.argv[1])
from scripts import migrate_iot_v14 as m
from infra_deploy.protocol import Rejected
original=m.Ops.verify_private
def inject(self,state):
    original(self,state)
    # The actual candidate is healthy but must not be publicly attached.
    for suffix in ("app","mosquitto","provisioner"):
        name=m.v.PROJECT+"-"+suffix+"-1"
        raw=subprocess.check_output(["docker","inspect","--format","{{json .HostConfig.PortBindings}}",name],text=True)
        import json
        assert not any((json.loads(raw) or {}).values())
    print("FIXTURE: verified actual private v1.4 candidate; inject failure before commit barrier",flush=True)
    raise Rejected("fixture-only precommit failure")
m.Ops.verify_private=inject
sys.argv=["migrate_iot_v14.py","--apply"]
try:m.main()
except SystemExit as ex:assert ex.code==1
else:raise AssertionError("Injected failure unexpectedly committed")
PYFAIL
  [[ "$(sudo /usr/bin/python3 -I -B -c 'import json; print(json.load(open("/etc/infra-control-v2/iot-real/v14-state.json"))["phase"])')" == rolled_back ]]
  [[ "$(docker inspect --format '{{.Config.Image}}' infra-iot-platform-real-v1-app-1)" == "ghcr.io/peppa2k3/iot-platform@sha256:761e9e07df47b4b2c4e4683785b233bb861d729134cbf4e3923ca8fcc0a097a2" ]]
  [[ -z "$(docker ps -q --filter label=com.docker.compose.project=infra-iot-platform-real-v1 --filter label=com.docker.compose.service=provisioner)" ]]
  [[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://iot.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$old_marker" ]]
  node "$repo/tests/iot_v14_migration_fixture.mjs" rollback "$fixture" "$app"
else
  # Real root admin enrollment copies the verified predecessor public key into
  # a new locked, fixed-command account. No owner secret or Docker grant.
  sudo /usr/bin/python3 -I -B "$repo/scripts/enroll_iot_v14_remote.py"
  if getent passwd infra-ci-iot-v14 >/dev/null; then echo "Preview created account"; exit 1; fi
  sudo /usr/bin/python3 -I -B "$repo/scripts/enroll_iot_v14_remote.py" --apply --approve-pinned-iot-v14
  sudo /usr/bin/python3 -I -B "$repo/scripts/enroll_iot_v14_remote.py" --apply --approve-pinned-iot-v14
  [[ "$(id -Gn infra-ci-iot-v14)" == infra-ci-iot-v14 ]]
  key="$fixture/v13-work/key"
  ssh-keygen -t ed25519 -q -N '' -f "$fixture/v14-hostkey"
  printf '[127.0.0.1]:22844 %s\n' "$(awk '{print $1,$2}' "$fixture/v14-hostkey.pub")" > "$fixture/v14-known"
  cat > "$fixture/v14-sshd.conf" <<SSHD
Port 22844
ListenAddress 127.0.0.1
HostKey $fixture/v14-hostkey
PidFile $fixture/v14-sshd.pid
UsePAM yes
PubkeyAuthentication yes
StrictModes yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers infra-ci-iot-v14
PermitRootLogin no
AllowTcpForwarding no
PermitTTY no
SSHD
  sudo /usr/sbin/sshd -t -f "$fixture/v14-sshd.conf"
  sudo /usr/sbin/sshd -f "$fixture/v14-sshd.conf"
  remote=(ssh -F /dev/null -T -p 22844 -i "$key" -o BatchMode=yes -o IdentitiesOnly=yes
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$fixture/v14-known"
    -o GlobalKnownHostsFile=/dev/null -o ClearAllForwardings=yes -o ForwardAgent=no
    infra-ci-iot-v14@127.0.0.1)
  if "${remote[@]}" id </dev/null; then echo "Unexpected remote shell"; exit 1;fi
  if "${remote[@]}" 'iot-v14-deploy extra' </dev/null; then echo "Unexpected extra args"; exit 1;fi
  if sudo -u infra-ci-iot-v14 sudo -n /usr/local/sbin/infra-iot-v14-host arbitrary </dev/null; then echo "Unexpected broad sudo"; exit 1;fi
  if sudo -u infra-ci-iot-v14 sudo -n /usr/local/sbin/infra-iot-release-host status </dev/null; then echo "Unexpected predecessor grant"; exit 1;fi
  if sudo -u infra-ci-iot-v14 docker ps >/dev/null 2>&1; then echo "Unexpected Docker permission"; exit 1;fi
  "${remote[@]}" iot-v14-status </dev/null | tee "$fixture/status"
  tail -n1 "$fixture/status" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["phase"]=="not_started" and r["result"]=="status"'
  "${remote[@]}" iot-v14-deploy </dev/null | tee "$fixture/deploy"
  tail -n1 "$fixture/deploy" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["phase"]=="completed" and r["result"]=="deployed" and r["health"]=="healthy"'
  "${remote[@]}" iot-v14-deploy </dev/null | tee "$fixture/replay"
  tail -n1 "$fixture/replay" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["phase"]=="completed" and r["result"]=="already_healthy" and r["health"]=="healthy"'
  "${remote[@]}" iot-v14-status </dev/null | tee "$fixture/status-after"
  tail -n1 "$fixture/status-after" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["phase"]=="completed" and r["health"]=="healthy"'
  [[ "$(sudo /usr/bin/python3 -I -B -c 'import json; print(json.load(open("/etc/infra-control-v2/iot-real/v14-state.json"))["phase"])')" == completed ]]
  sudo /usr/bin/python3 -I -B "$repo/scripts/migrate_iot_v14.py" --status
  [[ "$(docker inspect --format '{{.State.Health.Status}}' infra-iot-platform-real-v1-provisioner-1)" == healthy ]]
  node "$repo/tests/iot_v14_migration_fixture.mjs" managed "$fixture" "$app"
  # Once publicly committed, even a recovery request is forward-only.
  sudo /usr/bin/python3 -I -B "$repo/scripts/migrate_iot_v14.py" --recover
  [[ "$(sudo /usr/bin/python3 -I -B -c 'import json; print(json.load(open("/etc/infra-control-v2/iot-real/v14-state.json"))["phase"])')" == completed ]]
fi
snapshot > "$fixture/new-material"
cmp "$fixture/old-material" "$fixture/new-material"
[[ "$(docker inspect --format '{{.Id}}' infra-iot-platform-real-v1-mongo-1)" == "$mongo_id" ]]
[[ "$(docker ps -aq --filter label=com.docker.compose.project=infra-personal-profile-staging | sort)" == "$profile_ids" ]]
[[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://profile.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$profile_marker" ]]
docker volume inspect infra-iot-platform-real-v1_mongo infra-iot-platform-real-v1_mqtt >/dev/null
echo "PASS: exact v1.3 to v1.4 host transaction $scenario; preserved old credential material, data volume, Mongo/profile identity. No real devices or VPS."
