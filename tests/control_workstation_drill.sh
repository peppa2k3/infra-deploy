#!/usr/bin/env bash
# Exercise the Windows-compatible PowerShell helper with disposable key data and a local mock CLI.
set -euo pipefail
work="$(mktemp -d)"; chmod 700 "$work"; trap 'rm -rf "$work"' EXIT
export CONTROL_TEST_DIR="$work"; mkdir "$work/bin" "$work/written"
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
ssh-keygen -q -t ed25519 -N '' -f "$work/server"
printf 'vps.example.test %s\n' "$(awk '{print $1,$2}' "$work/server.pub")" >"$work/known"
cat >"$work/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == api && "$2" == repos/peppa2k3/infra-control ]]; then printf 'true\n'; exit; fi
if [[ "$1 $2" == "secret list" ]]; then
  find "$CONTROL_TEST_DIR/written" -type f -printf '%f\n'
  exit
fi
if [[ "$1 $2" == "secret set" && "$#" == 5 && "$4 $5" == "--repo peppa2k3/infra-control" && "$3" =~ ^CONTROL_SSH_(HOST|PORT|KEY|KNOWN_HOSTS)$ ]]; then
  umask 077; cat >"$CONTROL_TEST_DIR/written/$3"; exit
fi
exit 2
SH
chmod 755 "$work/bin/gh"; export PATH="$work/bin:$PATH"
args=(pwsh -NoProfile -NonInteractive -File examples/private-control/tools/Set-ControlSecrets.ps1 -VpsHost vps.example.test -PrivateKeyPath "$work/key" -KnownHostsPath "$work/known" -Port 22)
"${args[@]}"
[[ -z "$(ls -A "$work/written")" ]]
"${args[@]}" -Apply
cmp -s "$work/key" "$work/written/CONTROL_SSH_KEY"
[[ "$(cat "$work/written/CONTROL_SSH_HOST")" == vps.example.test ]]
[[ "$(wc -c <"$work/written/CONTROL_SSH_PORT")" == 2 ]]
[[ "$(cat "$work/written/CONTROL_SSH_KNOWN_HOSTS")" == "$(cat "$work/known")" ]]
if "${args[@]}" -Apply >/dev/null 2>&1; then echo "Unexpected overwrite without -Replace" >&2; exit 1; fi
echo "PASS: PowerShell dry-run, pinned host filtering, mocked four secret writes via stdin, overwrite refusal."
