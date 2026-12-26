#!/usr/bin/env bash
# Source only in disposable github-hosted CI. Synthetic local CA, no public DNS or ACME orders.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo "Disposable CI only"; exit 2; }
host="$1"; scratch="$2"
[[ ( "$host" =~ ^[a-z0-9.-]+\.example\.test$ || "$host" == ecommerce.techreview.io.vn ) && "$scratch" == /tmp/* ]]
mkdir -p "$scratch/tls"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$scratch/ca.key" -out "$scratch/ca.crt" \
  -days 1 -subj '/CN=Disposable staging drill CA' -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -addext 'subjectKeyIdentifier=hash' >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -keyout "$scratch/tls/leaf.key" -out "$scratch/leaf.csr" \
  -subj "/CN=$host" >/dev/null 2>&1
printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' "$host" > "$scratch/san"
openssl x509 -req -in "$scratch/leaf.csr" -CA "$scratch/ca.crt" -CAkey "$scratch/ca.key" \
  -CAcreateserial -out "$scratch/tls/leaf.crt" -days 1 -extfile "$scratch/san" >/dev/null 2>&1
sudo install -m 0644 "$scratch/ca.crt" /usr/local/share/ca-certificates/infra-drill.crt
sudo update-ca-certificates >/dev/null
printf '127.0.0.1 %s\n' "$host" | sudo tee -a /etc/hosts >/dev/null
cat >"$scratch/tls/dynamic.yml" <<'YML'
tls:
  certificates:
    - certFile: /tls/leaf.crt
      keyFile: /tls/leaf.key
YML
docker network create control-ci-proxy >/dev/null
docker run -d --name traefik --network control-ci-proxy -p 127.0.0.1:443:443 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro -v "$scratch/tls:/tls:ro" traefik:v3.6.1 \
  --entrypoints.web.address=:80 --entrypoints.websecure.address=:443 --providers.docker=true \
  --providers.docker.exposedbydefault=false --providers.file.filename=/tls/dynamic.yml \
  --certificatesresolvers.ci.acme.caserver=https://127.0.0.1:9/directory \
  --certificatesresolvers.ci.acme.email=ci@example.test --certificatesresolvers.ci.acme.httpchallenge.entrypoint=web >/dev/null
