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
cmd=(sudo /usr/bin/python3 -I -B scripts/bootstrap_control.py --policy "$work/policy.json" --public-key "$work/key.pub")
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
AllowUsers infra-ci-control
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
cp "$work/first.json" requests/current.json; run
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
