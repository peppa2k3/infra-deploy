#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo "Disposable CI only"; exit 2; }
repo="$PWD"; work="$(mktemp -d)"; host=nginx-unprivileged.staging.example.test
bash tests/control_proxy_fixture.sh "$host" "$work"
if [[ ! -x /usr/sbin/sshd ]]; then sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server; fi
sudo install -d -m 0755 /run/sshd
sudo ssh-keygen -A
# Normalize the known runner fixture only, never alter sudoers on a deployed VPS.
if sudo test -f /etc/sudoers.d/runner && sudo test ! -L /etc/sudoers.d/runner; then sudo chmod 0440 /etc/sudoers.d/runner; fi
ssh-keygen -t ed25519 -q -N '' -f "$work/key"
ssh-keygen -t ed25519 -q -N '' -f "$work/hostkey"
python3 - "$work/policy.json" <<'PY'
import json,sys
p=json.load(open("examples/control/policy.json"))
p.update(owner="nginx",zone="example.test",staging_zone="staging.example.test",repo_prefix="nginx-",aliases={},owner_email="owner@example.test")
p["proxy"].update(network="control-ci-proxy",resolver="ci")
open(sys.argv[1],"w").write(json.dumps(p))
PY
# Install the actual, previously released broker to reproduce the live upgrade path.
git fetch --quiet --no-tags --depth=1 origin 8bcb071706e1ae43aee9de941fa27c3efc3065bf
git worktree add --quiet --detach "$work/old-release" 8bcb071706e1ae43aee9de941fa27c3efc3065bf
cmd=(sudo /usr/bin/python3 -I -B "$work/old-release/scripts/bootstrap_control.py" --policy "$work/policy.json" --public-key "$work/key.pub")
"${cmd[@]}"
if getent passwd infra-ci-control >/dev/null; then echo "Dry run changed host" >&2; exit 1; fi
if ! "${cmd[@]}" --apply; then
  # Isolated runner only: show effective sudo grammar to diagnose a fail-closed installer.
  sudo /usr/bin/sudo -l -U infra-ci-control || true
  exit 1
fi
"${cmd[@]}" --apply
cat > "$work/sshd_config" <<EOF
Port 22842
ListenAddress 127.0.0.1
HostKey $work/hostkey
PidFile $work/sshd.pid
UsePAM yes
PubkeyAuthentication yes
StrictModes yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers infra-ci-control infra-ci-iot
PermitRootLogin no
AllowTcpForwarding no
PermitTTY no
EOF
sudo /usr/sbin/sshd -t -f "$work/sshd_config"
sudo /usr/sbin/sshd -f "$work/sshd_config"
mkdir -p "$work/private/requests"; cd "$work/private"
export HOST=127.0.0.1 PORT=22842 KEY PIN
# Include Windows CRLF to exercise the workstation-to-runner key handoff.
KEY="$(sed 's/$/\r/' "$work/key")"
PIN="$(printf '[127.0.0.1]:22842 %s' "$(awk '{print $1,$2}' "$work/hostkey.pub")")"
run(){ python3 -I -B "$repo/examples/private-control/tools/send_intent.py"; }
python3 - "$work" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]); common={"v":2,"env":"staging","app":"nginx-unprivileged"}
repo="ghcr.io/nginx/nginx-unprivileged@sha256:"
enroll={**common,"op":"enroll","repo":"nginx-unprivileged","template":"web8080-v1"}
a={**common,"op":"deploy","expected":None,"release":"a"*40,"images":{"web":repo+"b21a4fb0c5ab736b3f6f6f268d1b99880a1e5b3d45bab58791280ec317aaa25d"}}
b={**common,"op":"deploy","expected":"a"*40,"release":"b"*40,"images":{"web":repo+"7ed6972cf804e680256d3dabe6e60e74eb47ea5ca385e9bb82e49d534cc9d6c5"}}
for fn,v in (("first",[enroll,a]),("second",[b]),("rollback",[{**common,"op":"rollback","expected":"b"*40,"to":"a"*40}]),("status",[{**common,"op":"status"}])):
 (p/(fn+".json")).write_text(json.dumps(v))
PY
# Legitimate existing grouped Traefik rule; old guard refuses it. Leave the running
# container and its routing configuration untouched throughout the upgrade.
docker run -d --name existing-grouped-rule --network control-ci-proxy \
  --label traefik.enable=true --label traefik.http.routers.existing.entrypoints=websecure \
  --label 'traefik.http.routers.existing.rule=Host(`techreview.example.test`) && (PathPrefix(`/api/`) || PathPrefix(`/uploads/`) || PathPrefix(`/socket.io/`))' \
  --label traefik.http.services.existing.loadbalancer.server.port=8080 \
  ghcr.io/nginx/nginx-unprivileged@sha256:b21a4fb0c5ab736b3f6f6f268d1b99880a1e5b3d45bab58791280ec317aaa25d >/dev/null
before_route="$(docker inspect --format '{{.Id}} {{.State.Running}} {{json .Config.Labels}}' existing-grouped-rule)"
cp "$work/first.json" requests/current.json
if run >"$work/old-result" 2>&1; then echo "Old broker unexpectedly enrolled grouped rule"; exit 1; fi
grep -F 'Existing HTTPS router overlaps or is ambiguous' "$work/old-result"
sudo test ! -e /etc/infra-control-v2/apps/nginx-unprivileged
sudo test ! -e /var/lib/infra-control-v2/releases/nginx-unprivileged
upgrade=(sudo /usr/bin/python3 -I -B "$repo/scripts/upgrade_control_router.py")
module=/usr/local/lib/infra-control-v2/control_v2/broker.py
snapshot(){ sudo sha256sum /etc/infra-control-v2/{policy,installation}.json /etc/sudoers.d/infra-ci-control \
        /var/lib/infra-ci-control/.ssh/authorized_keys /var/lib/infra-control-v2/audit.jsonl \
        /usr/local/lib/infra-control-v2/control_v2/{model,serve,__init__}.py \
        /usr/local/lib/infra-control-v2/infra_deploy/*.py /usr/local/sbin/infra-control-{key,host}; }
snapshot > "$work/before-preserve"
before_module="$(sudo sha256sum "$module")"
"${upgrade[@]}" | grep 'DRY RUN PASS'
[[ "$(sudo sha256sum "$module")" == "$before_module" ]]
# These deliberate modifications are permitted only in the disposable CI fixture.
sudo chmod 0664 "$module"
if "${upgrade[@]}" --apply; then echo "Unexpected mode-drift acceptance"; exit 1; fi
sudo chmod 0644 "$module"
if sudo flock /var/lib/infra-control-v2/lock "${upgrade[@]:1}" --apply; then echo "Upgrade unexpectedly bypassed broker lock"; exit 1; fi
if sudo -u infra-ci-control sudo -n /usr/bin/python3 -I -B "$repo/scripts/upgrade_control_router.py" --apply; then
  echo "Control key account unexpectedly allowed to upgrade"; exit 1
fi
"${upgrade[@]}" --apply | grep 'UPGRADE PASS'
sudo cmp "$module" "$repo/control_v2/broker.py"
"${upgrade[@]}" --apply | grep 'ALREADY UPDATED'
snapshot > "$work/after-preserve"
cmp "$work/before-preserve" "$work/after-preserve"
[[ "$(docker inspect --format '{{.Id}} {{.State.Running}} {{json .Config.Labels}}' existing-grouped-rule)" == "$before_route" ]]
echo "PASS: real previous release failed closed, admin-only dry-run and atomic one-module upgrade, original policy/key/sudo/audit/router preserved."
run
curl --noproxy '*' --fail --silent --show-error "https://$host/" >/dev/null
cp "$work/second.json" requests/current.json; run
cp "$work/rollback.json" requests/current.json; run
run | grep 'already-rolled-back'
cp "$work/status.json" requests/current.json; run | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["current"]=="a"*40 and r["previous"]=="b"*40 and r["pending"] is None'
# Only the fixed wrapper and staging interface may be used.
printf '%s\n' "$PIN" > "$work/known"
if ssh -F /dev/null -T -p 22842 -i "$work/key" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
      -o UserKnownHostsFile="$work/known" infra-ci-control@127.0.0.1 status </dev/null; then echo "Unexpected original command accepted"; exit 1; fi
if sudo -u infra-ci-control sudo -n /usr/local/sbin/infra-control-host other </dev/null; then echo "Unexpected sudo arguments accepted"; exit 1; fi
sudo test -s /var/lib/infra-control-v2/audit.jsonl
echo "PASS: real private client -> pinned SSH -> sudo broker -> two GHCR digests -> Traefik HTTPS -> rollback; no production or DNS."

# Validate the separate real-IoT restricted account on disposable SSH fixture.
# No real candidate exists in this web-only fixture, so status must refuse
# cleanly and deploy is intentionally not invoked.
if [[ -f "$repo/scripts/enroll_iot_remote.py" ]]; then
  enroll_iot=(sudo /usr/bin/python3 -I -B "$repo/scripts/enroll_iot_remote.py")
  snapshot > "$work/before-iot-enroll"
  before_module="$(sudo sha256sum "$module")"
  "${enroll_iot[@]}" | grep 'DRY RUN PASS'
  if getent passwd infra-ci-iot >/dev/null; then echo "IoT dry run changed account"; exit 1; fi
  if "${enroll_iot[@]}" --apply; then echo "IoT apply accepted without pinned approval"; exit 1; fi
  "${enroll_iot[@]}" --apply --approve-pinned-iot-release | grep 'ENROLLMENT PASS'
  "${enroll_iot[@]}" --apply --approve-pinned-iot-release | grep 'ENROLLMENT PASS'
  snapshot > "$work/after-iot-enroll"
  cmp "$work/before-iot-enroll" "$work/after-iot-enroll"
  [[ "$(sudo sha256sum "$module")" == "$before_module" ]]
  iot_ssh=(ssh -F /dev/null -T -p 22842 -i "$work/key" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/known" infra-ci-iot@127.0.0.1)
  if "${iot_ssh[@]}" iot-release-status </dev/null >"$work/iot-status"; then echo "Unexpected healthy IoT status in web fixture"; exit 1; fi
  python3 - "$work/iot-status" <<'PYFIX'
import json,sys
v=json.load(open(sys.argv[1]))
assert v=={"result":"refused_or_failed","attempt":None,"last_migration_failure":None}
PYFIX
  if "${iot_ssh[@]}" 'iot-release-status extra' </dev/null; then echo "Unexpected SSH argument acceptance"; exit 1; fi
  if sudo -u infra-ci-iot sudo -n /usr/local/sbin/infra-iot-release-host arbitrary </dev/null; then echo "Unexpected sudo argument acceptance"; exit 1; fi
  if sudo -u infra-ci-iot sudo -n /usr/bin/docker version </dev/null; then echo "Unexpected Docker privilege"; exit 1; fi
  echo "PASS: exact IoT SSH enrollment, old control unchanged, privilege and command boundary."
fi
