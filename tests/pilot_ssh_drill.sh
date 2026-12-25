#!/usr/bin/env bash
# Disposable GitHub-hosted runner ONLY; this creates a test user and isolated SSH daemon.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo "Disposable GitHub-hosted CI only"; exit 2; }
work="$(mktemp -d)"
chmod 700 "$work"
cleanup() {
  if [[ -f "$work/sshd.pid" ]]; then
    sudo kill "$(cat "$work/sshd.pid")" || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT
if [[ ! -x /usr/sbin/sshd ]]; then
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server
fi
sudo install -d -m 0755 /run/sshd
sudo ssh-keygen -A
# The disposable runner image may ship its own sudoers entry with mode 0644.
# Normalize ONLY that runner fixture. The production installer still refuses
# any invalid existing sudoers policy and never chmods existing host entries.
if sudo test -f /etc/sudoers.d/runner && sudo test ! -L /etc/sudoers.d/runner; then
  sudo chmod 0440 /etc/sudoers.d/runner
fi
sudo /usr/sbin/visudo -c
ssh-keygen -q -t ed25519 -N '' -f "$work/client"
ssh-keygen -q -t ed25519 -N '' -f "$work/host"
ssh_port=22841
pilot_port=19081
# Verify dry-run doesn't create the user; then apply, repeat, and test real SSH.
sudo /usr/bin/python3 -I scripts/bootstrap_pilot.py --public-key "$work/client.pub" --port "$pilot_port"
if getent passwd infra-ci-pilot >/dev/null; then
  echo "Dry-run changed user database" >&2; exit 1
fi
sudo /usr/bin/python3 -I scripts/bootstrap_pilot.py --public-key "$work/client.pub" --port "$pilot_port" --apply
sudo /usr/bin/python3 -I scripts/bootstrap_pilot.py --public-key "$work/client.pub" --port "$pilot_port" --apply
cat >"$work/sshd_config" <<EOF
Port $ssh_port
ListenAddress 127.0.0.1
HostKey $work/host
PidFile $work/sshd.pid
UsePAM yes
PubkeyAuthentication yes
StrictModes yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers infra-ci-pilot
PermitRootLogin no
AllowTcpForwarding no
PermitTTY no
LogLevel VERBOSE
EOF
sudo /usr/sbin/sshd -t -f "$work/sshd_config"
sudo /usr/sbin/sshd -f "$work/sshd_config" -E "$work/sshd.log"
printf '[127.0.0.1]:%s %s\n' "$ssh_port" "$(awk '{print $1,$2}' "$work/host.pub")" > "$work/known_hosts"
sshcmd=(ssh -F /dev/null -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes
  -o UserKnownHostsFile="$work/known_hosts" -o GlobalKnownHostsFile=/dev/null
  -o ConnectTimeout=5 -p "$ssh_port" -i "$work/client" infra-ci-pilot@127.0.0.1)
status='{"version":1,"app":"pilot","environment":"staging","operation":"status"}'
printf '%s' "$status" | "${sshcmd[@]}" deploy | python3 -c 'import json,sys; row=json.load(sys.stdin); assert row["project"]=="infra-pilot-staging" and row["current"] is None'
if "${sshcmd[@]}" id </dev/null; then echo "Unrestricted shell allowed!" >&2; exit 1; fi
if printf '%s' '{"version":1,"app":"other","environment":"staging","operation":"status"}' | "${sshcmd[@]}" deploy; then echo "Wrong target accepted!" >&2; exit 1; fi
if sudo -u infra-ci-pilot sudo -n /usr/local/sbin/infra-deploy-host other staging </dev/null; then echo "Unexpected sudo authorization!" >&2; exit 1; fi
repo=docker.io/library/nginx
docker pull "$repo:alpine" >/dev/null
digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$repo:alpine")"
digest="${digest##*@}"
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
python3 - "$repo@$digest" <<'PY' >"$work/release.json"
import hashlib,json,sys
ref=sys.argv[1]
print(json.dumps({"version":1,"app":"pilot","environment":"staging","operation":"deploy",
                  "release":hashlib.sha256(ref.encode()).hexdigest()[:40],"images":{"web":ref}}))
PY
"${sshcmd[@]}" deploy <"$work/release.json" | python3 -c 'import json,sys; assert json.load(sys.stdin)["status"]=="healthy"'
curl --fail --silent --show-error "http://127.0.0.1:$pilot_port/" >/dev/null
printf '%s' "$status" | "${sshcmd[@]}" deploy | python3 -c 'import json,sys; row=json.load(sys.stdin); assert row["current"] is not None and row["pending"] is None'
echo "PASS: dry-run, idempotent bootstrap, real pinned SSH, scoped sudo, shell/target rejection, Docker deploy and localhost HTTP."
