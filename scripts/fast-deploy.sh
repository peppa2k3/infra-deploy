#!/usr/bin/env bash
# Run in the existing Compose directory. Candidate env must be staged separately.
set -euo pipefail
umask 077
project=${1:?expected Compose project}
[[ $project =~ ^[a-z0-9][a-z0-9_-]*$ && -f .env.next && ! -L .env.next && ! -L .env ]] || exit 2
exec 9>.deploy.lock
flock -n 9 || exit 3
chmod 600 .env.next
dc() { docker compose -p "$project" --env-file "$1" "${@:2}"; }
dc .env.next config -q
dc .env.next pull
previous=false
if [[ -f .env ]]; then
  cp .env .env.previous.tmp
  chmod 600 .env.previous.tmp
  mv -f .env.previous.tmp .env.previous
  previous=true
fi
mv .env.next .env
if dc .env up -d --no-build --pull never --wait --wait-timeout 90; then
  dc .env ps
  exit 0
fi
if $previous; then
  cp .env.previous .env.restore
  mv .env.restore .env
  dc .env up -d --no-build --pull never --wait --wait-timeout 90 || {
    echo "Rollback failed" >&2
    exit 5
  }
  echo "Previous env restored, verify endpoint" >&2
else
  echo "First deploy failed, inspect project" >&2
fi
exit 4
