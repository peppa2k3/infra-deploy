#!/usr/bin/env bash
# Disposable GitHub runner ONLY. Synthetic host state and credentials, localhost DNS/certs.
set -Eeuo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || exit 2
scenario="${1:-success}"
[[ "$scenario" == success || "$scenario" == failed-private-start || "$scenario" == failed-public-start || "$scenario" == dns-upgrade || "$scenario" == remote-dns-upgrade ]]
repo="$PWD";work="$(mktemp -d)"
[[ ! -e /etc/infra-control-v2 && ! -e /var/lib/infra-control-v2 ]]
for h in iot.techreview.io.vn profile.techreview.io.vn; do
  printf '127.0.0.1 %s\n' "$h" | sudo tee -a /etc/hosts >/dev/null
done
for h in iot.techreview.io.vn profile.techreview.io.vn; do [[ "$(getent ahostsv4 "$h" | awk '{print $1}' | sort -u)" == 127.0.0.1 ]]; done
mkdir -p "$work/tls"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca.key" -out "$work/ca.crt" -days 1 -subj '/CN=Disposable IoT cutover fixture' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -addext 'subjectKeyIdentifier=hash' >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -keyout "$work/tls/leaf.key" -out "$work/leaf.csr" -subj '/CN=iot.techreview.io.vn' >/dev/null 2>&1
printf 'subjectAltName=DNS:iot.techreview.io.vn,DNS:profile.techreview.io.vn\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' > "$work/san"
openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -out "$work/tls/leaf.crt" -days 1 -extfile "$work/san" >/dev/null 2>&1
openssl verify -x509_strict -purpose sslserver -verify_hostname iot.techreview.io.vn -CAfile "$work/ca.crt" "$work/tls/leaf.crt"
openssl verify -x509_strict -purpose sslserver -verify_hostname profile.techreview.io.vn -CAfile "$work/ca.crt" "$work/tls/leaf.crt"
sudo install -m 0644 "$work/ca.crt" /usr/local/share/ca-certificates/infra-iot-fixture.crt
sudo update-ca-certificates >/dev/null
cat >"$work/tls/dynamic.yml" <<'YML'
tls:
  certificates:
    - certFile: /tls/leaf.crt
      keyFile: /tls/leaf.key
YML
docker network create control-ci-proxy >/dev/null
docker run -d --name traefik --network control-ci-proxy -p 127.0.0.1:443:443 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro -v "$work/tls:/tls:ro" traefik:v3.6.1 \
  --entrypoints.web.address=:80 --entrypoints.websecure.address=:443 --providers.docker=true \
  --providers.docker.exposedbydefault=false --providers.file.filename=/tls/dynamic.yml \
  --certificatesresolvers.ci.acme.caserver=https://127.0.0.1:9/directory \
  --certificatesresolvers.ci.acme.email=ci@example.test --certificatesresolvers.ci.acme.httpchallenge.entrypoint=web >/dev/null
if [[ ! -x /usr/sbin/sshd ]]; then sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server; fi
sudo install -d -m 0755 /run/sshd
sudo ssh-keygen -A
if sudo test -f /etc/sudoers.d/runner && sudo test ! -L /etc/sudoers.d/runner; then sudo chmod 0440 /etc/sudoers.d/runner; fi
ssh-keygen -t ed25519 -q -N '' -f "$work/key"
python3 - "$work/policy.json" <<'PY'
import json,sys
p=json.load(open("examples/control/policy.json"))
p.update(owner_email="owner@example.test")
p["aliases"]["iot-platform"]={"repo":"iot-platform","template":"web8080-v1","domain":"iot.techreview.io.vn"}
p["proxy"].update(network="control-ci-proxy",resolver="ci")
open(sys.argv[1],"w").write(json.dumps(p))
PY
sudo /usr/bin/python3 -I -B "$repo/scripts/bootstrap_control.py" --policy "$work/policy.json" --public-key "$work/key.pub" --apply
# Use the already-public, pinned profile/demo images with freshly generated
# fixture credentials. The real VPS and its registry credentials are not used.
sudo /usr/bin/python3 - "$repo" <<'PY'
import sys
sys.path.insert(0,sys.argv[1])
from control_v2.broker import Broker,VerifiedController
from scripts.preflight_control_iot_real import DEMO_RELEASE
from urllib.request import Request,ProxyHandler,build_opener
from infra_deploy.engine import NoRedirect
import time,subprocess
original=VerifiedController.check_route
def diagnostic(self,url,timeout):
    # The production verifier still decides success. Print only public fixture
    # HTTP status, revision marker and TLS failure type if route is not ready.
    try:
        with build_opener(ProxyHandler({}),NoRedirect()).open(Request(url+"?infra_check=0123456789abcdef"),timeout=5) as r:
            print("fixture initial HTTPS",url,r.status,"marker",r.headers.get("X-Infra-Staging-Revision"),"expected",self.route_mark,flush=True)
    except Exception as e: print("fixture initial HTTPS",url,type(e).__name__,str(e)[:250],flush=True)
    try: return original(self,url,timeout)
    except Exception:
        subprocess.run(["curl","--noproxy","*","--max-time","8","-sS","-D","-","-o","/dev/null",url+"?infra_check=0123456789abcdef"],check=False)
        subprocess.run(["docker","logs","--tail","20","traefik"],check=False)
        raise
VerifiedController.check_route=diagnostic
b=Broker()
profile={"v":2,"env":"staging","app":"personal-profile"}
iot={"v":2,"env":"staging","app":"iot-platform"}
b.handle({**profile,"op":"enroll","repo":"profile_personal","template":"profile-pg-v1"})
result=b.handle({**profile,"op":"deploy","expected":None,"release":"1002ab66269c7784e0d04e6fd12a4818effb07ec","images":{
 "web":"ghcr.io/peppa2k3/profile_personal/web@sha256:4f4a9a21866ac5b8e5d1df32055ff62c13ce0d5b26a26a39fffd4ee8b39183b0",
 "migrate":"ghcr.io/peppa2k3/profile_personal/migrate@sha256:8763a783c45f5ee024747426b369540a12501c367ac3fd7f9b251a042c26154e"}})
assert result.get("status")=="healthy"
b.handle({**iot,"op":"enroll","repo":"iot-platform","template":"web8080-v1"})
result=b.handle({**iot,"op":"deploy","expected":None,**DEMO_RELEASE})
assert result.get("status")=="healthy"
print("PASS: profile and demo established in isolated runner with pinned images")
PY
# Seed synthetic hidden runtime exactly as admin's password-manager prompt
# would. Then execute the actual admin cert/credential provisioning helper.
sudo /usr/bin/python3 - "$repo" <<'PY'
import sys,secrets,hashlib
sys.path.insert(0,sys.argv[1])
from scripts import provision_real_iot as q
q.root_dir(q.ROOT.parent);q.root_dir(q.ROOT,create=True)
values={k:secrets.token_hex(32) for k in q.FIELDS};values["ADMIN_USER"]="iot-admin"
raw="".join(f"{k}={values[k]}\n" for k in q.FIELDS).encode()
q.parse_runtime(raw);q.install_once(q.ROOT/"runtime.env",raw)
q.install_once(q.ROOT/"runtime.sha256",(hashlib.sha256(raw).hexdigest()+"\n").encode())
PY
sudo /usr/bin/python3 -I -B scripts/provision_real_iot.py init --apply
before="$(curl --noproxy '*' -fsS -D - -o /dev/null https://iot.techreview.io.vn/ | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')"
profile="$(curl --noproxy '*' -fsS -D - -o /dev/null https://profile.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')"
[[ -n "$before" && -n "$profile" ]]
profile_ids="$(docker ps -aq --filter label=com.docker.compose.project=infra-personal-profile-staging | sort)"
[[ -n "$profile_ids" ]]
original_broker="$(sudo sha256sum /usr/local/lib/infra-control-v2/control_v2/broker.py | awk '{print $1}')"
[[ "$original_broker" == e8a31af4842a6bd79afa0c6c257130f90970ae6ea76ffa451664d5317800b54c ]]
# In the disposable fixture only, emit diagnostic errors for the exact projected
# Docker metadata if the production preflight refuses. No runtime secret outputs.
if ! sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py; then
  sudo /usr/bin/python3 -I -B - "$repo" <<'PYINSPECT'
import sys,subprocess
sys.path.insert(0,sys.argv[1])
from control_v2.iot_phase_capacity import FORMAT
for project in ["infra-personal-profile-staging","infra-iot-platform-staging"]:
    ids=subprocess.check_output(["docker","ps","-aq","--filter","label=com.docker.compose.project="+project],text=True).split()
    for cid in ids:
        r=subprocess.run(["docker","inspect","--format",FORMAT,cid],text=True,capture_output=True)
        print("fixture projected inspect",project,cid[:12],"returncode",r.returncode,"error",r.stderr[:400])
PYINSPECT
  exit 1
fi
[[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://iot.techreview.io.vn/ | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$before" ]]
if [[ "$scenario" == dns-upgrade || "$scenario" == remote-dns-upgrade ]]; then
  # Deliberately introduce misleading shorthand DNS records on the synthetic
  # shared proxy network, while the candidate DB/MQTT stay private.
  docker run -d --name fixture-legacy-dns --network control-ci-proxy --network-alias mongo --network-alias mosquitto \
    --memory 32m --cpus .05 --cap-drop ALL alpine:3.21 sleep 1200 >/dev/null
fi
if [[ "$scenario" != success ]]; then
  # Actual candidate startup, then fixture-only failure injected before public
  # activation. Production migration code, rollback and image bytes unchanged.
  sudo /usr/bin/python3 -I -B - "$repo" "$scenario" <<'PYFAIL'
import sys
sys.path.insert(0,sys.argv[1])
from scripts import migrate_iot_real as m
from infra_deploy.protocol import Rejected
scenario=sys.argv[2]
sentinel="""const {MongoClient}=require('mongodb'); (async()=>{
 const c=new MongoClient('mongodb://'+process.env.MONGO_USER+':'+process.env.MONGO_PASSWORD+'@'+process.env.MONGO_HOST+':27017/iot?authSource=iot');
 try {await c.connect();await c.db('iot').collection('retry_fixture').updateOne({_id:'retained'},{$set:{verified:true}},{upsert:true});}
 finally {await c.close();}
})().catch(()=>{process.exitCode=1})"""
def record(d,cmd):
    d.run(cmd+["exec","-T","app","node","-e",sentinel],60)
if scenario in ("dns-upgrade","remote-dns-upgrade"):
    # Old approved candidate under same immutable legacy bytes. Record data
    # before adding the shared network. Start its exact public Compose plan
    # without waiting, observe DNS, then inject a deterministic rollback.
    from control_v2.iot_real_release import LEGACY_RELEASE
    m.APPROVED_RELEASE=LEGACY_RELEASE
    original=m.prepare.start_staged_locked
    def record_private(*args,**kwargs):
        original(*args,**kwargs)
        record(args[2],m.prepare.compose_cmd(m.ROOT))
    m.prepare.start_staged_locked=record_private
    def observe_public(self,s):
        m.require_guard(s["release"])
        m.prepare.check_private_runtime(s["old_policy"],s["release"],self.d)
        expected=m.model.data(m.real.compose_plan(s["old_policy"],s["release"],public=True)[0])
        m.atomic_write(m.PUBLIC,expected)
        self.d.run(self.public_cmd(s)+["up","-d","--no-build","--pull","never"],360)
        legacy_ip=self.d.run(["inspect","--format","{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}","fixture-legacy-dns"],30).strip()
        real_ip=self.d.run(["inspect","--format","{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",m.real.PROJECT+"-mongo-1"],30).strip()
        lookup=self.d.run(["exec",m.real.PROJECT+"-app-1","node","-e",
            "require('node:dns').lookup('mongo',{family:4,all:true},(e,a)=>{if(e)process.exit(1);console.log(a.map(x=>x.address).join('\\n'))})"],30)
        ips=sorted(set(lookup.splitlines()))
        print("FIXTURE legacy shared alias DNS:",ips,"real private",real_ip,"shared decoy",legacy_ip,flush=True)
        if legacy_ip in ips:print("FIXTURE: legacy shorthand actually resolves the shared wrong endpoint",flush=True)
        else:print("FIXTURE: resolver preferred private endpoint this run; shorthand ambiguity remains possible",flush=True)
        raise Rejected("fixture-only rollback after legacy public DNS observation")
    m.Ops.start_public=observe_public
elif scenario=="failed-private-start":
    original=m.prepare.start_staged_locked
    def inject(*args,**kwargs):
        original(*args,**kwargs)
        record(args[2],m.prepare.compose_cmd(m.ROOT))
        print("FIXTURE: actual private candidate started; inject failure before public activation",flush=True)
        raise Rejected("fixture-only private startup failure")
    m.prepare.start_staged_locked=inject
else:
    original=m.Ops.verify_public
    def inject(self,s):
        original(self,s)
        record(self.d,self.public_cmd(s))
        print("FIXTURE: actual public route verified; inject failure before commit",flush=True)
        raise Rejected("fixture-only public startup failure")
    m.Ops.verify_public=inject
sys.argv=["migrate_iot_real.py","--apply","--approve-public-mqtt","--approve-demo-downtime"]
try: m.main()
except SystemExit as exc:
    assert exc.code==1
else: raise AssertionError("Failure fixture unexpectedly succeeded")
PYFAIL
  [[ "$(sudo /usr/bin/python3 -I -B -c 'import json;print(json.load(open("/etc/infra-control-v2/iot-real/cutover-state.json"))["phase"])')" == rolled_back ]]
  [[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://iot.techreview.io.vn/ | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$before" ]]
  [[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://profile.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$profile" ]]
  [[ "$(docker ps -aq --filter label=com.docker.compose.project=infra-personal-profile-staging | sort)" == "$profile_ids" ]]
  [[ "$(sudo sha256sum /usr/local/lib/infra-control-v2/control_v2/broker.py | awk '{print $1}')" == "$original_broker" ]]
  [[ -z "$(docker ps -q --filter label=com.docker.compose.project=infra-iot-platform-real-v1)" ]]
  docker volume inspect infra-iot-platform-real-v1_mongo infra-iot-platform-real-v1_mqtt >/dev/null
  echo "PASS: injected actual candidate failure restored exact demo, broker, profile containers and retained real volumes"
  runtime_hash="$(sudo sha256sum /etc/infra-control-v2/iot-real/runtime.env | awk '{print $1}')"
  if [[ "$scenario" == remote-dns-upgrade ]]; then
    # Snapshot the existing credentials/grants and installed original broker.
    # The new enrollment may add only its own independent root-owned files.
    sudo sha256sum /var/lib/infra-ci-control/.ssh/authorized_keys /etc/sudoers.d/infra-ci-control \
      /etc/infra-control-v2/policy.json /etc/infra-control-v2/installation.json > "$work/control-before-enroll"
    sudo /usr/bin/python3 -I -B scripts/enroll_iot_remote.py
    if getent passwd infra-ci-iot >/dev/null; then echo 'Enrollment preview unexpectedly created user'; exit 1; fi
    sudo /usr/bin/python3 -I -B scripts/enroll_iot_remote.py --apply --approve-pinned-iot-release
    sudo /usr/bin/python3 -I -B scripts/enroll_iot_remote.py --apply --approve-pinned-iot-release
    sudo sha256sum /var/lib/infra-ci-control/.ssh/authorized_keys /etc/sudoers.d/infra-ci-control \
      /etc/infra-control-v2/policy.json /etc/infra-control-v2/installation.json > "$work/control-after-enroll"
    cmp "$work/control-before-enroll" "$work/control-after-enroll"
    [[ "$(id -Gn infra-ci-iot)" == infra-ci-iot ]]
    [[ "$(sudo sha256sum /usr/local/lib/infra-control-v2/control_v2/broker.py | awk '{print $1}')" == "$original_broker" ]]
    ssh-keygen -t ed25519 -q -N '' -f "$work/iot-hostkey"
    printf '[127.0.0.1]:22843 %s\n' "$(awk '{print $1,$2}' "$work/iot-hostkey.pub")" > "$work/iot-known"
    cat > "$work/iot-sshd.conf" <<SSHD
Port 22843
ListenAddress 127.0.0.1
HostKey $work/iot-hostkey
PidFile $work/iot-sshd.pid
UsePAM yes
PubkeyAuthentication yes
StrictModes yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers infra-ci-iot infra-ci-control
PermitRootLogin no
AllowTcpForwarding no
PermitTTY no
SSHD
    sudo /usr/sbin/sshd -t -f "$work/iot-sshd.conf"
    sudo /usr/sbin/sshd -f "$work/iot-sshd.conf"
    remote=(ssh -F /dev/null -T -p 22843 -i "$work/key" -o BatchMode=yes -o IdentitiesOnly=yes \
      -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/iot-known" \
      -o GlobalKnownHostsFile=/dev/null -o ClearAllForwardings=yes -o ForwardAgent=no \
      infra-ci-iot@127.0.0.1)
    if "${remote[@]}" 'id' </dev/null; then echo 'Unexpected remote shell';exit 1;fi
    if "${remote[@]}" 'iot-release-deploy extra' </dev/null; then echo 'Unexpected extra args accepted';exit 1;fi
    if sudo -u infra-ci-iot sudo -n /usr/local/sbin/infra-iot-release-host arbitrary </dev/null; then echo 'Unexpected sudo args accepted';exit 1;fi
    if sudo -u infra-ci-iot sudo -n /usr/local/sbin/infra-control-host </dev/null; then echo 'Unexpected old control sudo grant';exit 1;fi
    if sudo -u infra-ci-iot docker ps >/dev/null 2>&1; then echo 'Unexpected direct Docker privilege';exit 1;fi
    "${remote[@]}" iot-release-status </dev/null | tee "$work/remote-status"
    grep -F 'demo_healthy_candidate_stopped' "$work/remote-status"
    "${remote[@]}" iot-release-deploy </dev/null | tee "$work/remote-deploy"
    tail -n1 "$work/remote-deploy" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["result"]=="deployed" and r["health"]=="healthy" and r["attempt"]["outcome"]=="completed"'
    "${remote[@]}" iot-release-deploy </dev/null | tee "$work/remote-replay"
    tail -n1 "$work/remote-replay" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["result"]=="already_healthy" and r["health"]=="healthy"'
    echo "PASS actual pinned SSH, one-time exact remote DNS upgrade+cutover, replay verified, no shell/Docker/broad sudo or old control mutation"
  elif [[ "$scenario" == dns-upgrade ]]; then
    storage_ids="$(docker ps -aq --filter label=com.docker.compose.project=infra-iot-platform-real-v1 --filter label=com.docker.compose.service=mongo | sort)"
    mqtt_ids="$(docker ps -aq --filter label=com.docker.compose.project=infra-iot-platform-real-v1 --filter label=com.docker.compose.service=mosquitto | sort)"
    sudo /usr/bin/python3 -I -B scripts/upgrade_iot_dns_candidate.py
    sudo /usr/bin/python3 -I -B scripts/upgrade_iot_dns_candidate.py --apply
    [[ "$(docker ps -aq --filter label=com.docker.compose.project=infra-iot-platform-real-v1 --filter label=com.docker.compose.service=mongo | sort)" == "$storage_ids" ]]
    [[ "$(docker ps -aq --filter label=com.docker.compose.project=infra-iot-platform-real-v1 --filter label=com.docker.compose.service=mosquitto | sort)" == "$mqtt_ids" ]]
    [[ -z "$(docker ps -q --filter label=com.docker.compose.project=infra-iot-platform-real-v1)" ]]
    [[ "$(sudo sha256sum /etc/infra-control-v2/iot-real/runtime.env | awk '{print $1}')" == "$runtime_hash" ]]
    echo "PASS: upgraded only exact stopped stateless app; persistent services and credentials unchanged"
  fi
  if [[ "$scenario" != remote-dns-upgrade ]]; then
  if ! sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --retry; then
    # Disposable fixture only: project mount destinations, not bind sources,
    # env or secrets. Diagnose upstream image-declared anonymous volumes.
    for cid in $(docker ps -aq --filter label=com.docker.compose.project=infra-iot-platform-real-v1); do
      docker inspect --format '{{.Name}} {{range .Mounts}}{{.Type}}:{{.Destination}} {{end}}' "$cid"
    done
    exit 1
  fi
  [[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://iot.techreview.io.vn/ | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$before" ]]
  sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --retry --apply --approve-public-mqtt --approve-demo-downtime
  fi
  [[ "$(sudo sha256sum /etc/infra-control-v2/iot-real/runtime.env | awk '{print $1}')" == "$runtime_hash" ]]
  sudo /usr/bin/python3 -I -B - <<'PYRETAINED'
import sys
from pathlib import Path
from subprocess import run
root=Path("/etc/infra-control-v2/iot-real")
code="""const {MongoClient}=require('mongodb'); (async()=>{
 const c=new MongoClient('mongodb://'+process.env.MONGO_USER+':'+process.env.MONGO_PASSWORD+'@'+process.env.MONGO_HOST+':27017/iot?authSource=iot');
 try {await c.connect();const x=await c.db('iot').collection('retry_fixture').findOne({_id:'retained'});if(x?.verified!==true)throw Error();}
 finally {await c.close();}
})().catch(()=>{process.exitCode=1})"""
assert len(list(root.glob("cutover-rolled-back-*.json")))==1
run(["docker","compose","--project-name","infra-iot-platform-real-v1","--project-directory",str(root),"--env-file",str(root/"runtime.env"),"-f",str(root/"public-compose.json"),"exec","-T","app","node","-e",code],check=True)
print("PASS: exact retry preserves Mongo record, credential hash, prior journal, profile and real volume")
PYRETAINED
else
  sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --apply --approve-public-mqtt --approve-demo-downtime
fi
if [[ "$scenario" == dns-upgrade || "$scenario" == remote-dns-upgrade ]]; then
  real_mongo="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' infra-iot-platform-real-v1-mongo-1)"
  resolved="$(docker exec infra-iot-platform-real-v1-app-1 node -e "require('node:dns').lookup('infra-iot-platform-real-v1-mongo-1',{family:4,all:true},(e,a)=>{if(e)process.exit(1);console.log(a.map(x=>x.address).join('\n'))})" | sort -u)"
  [[ "$resolved" == "$real_mongo" ]]
  [[ "$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' fixture-legacy-dns)" != "$real_mongo" ]]
  echo "PASS: real qualified Mongo DNS resolves exclusively to private service despite shared shorthand decoy"
fi
# Exercise the ACTUAL installed guarded broker, not the repository's original
# canonical broker. A low-memory future profile mutation must be refused.
sudo /usr/bin/python3 -I -B - <<'PYGUARD'
import sys
sys.path.insert(0,"/usr/local/lib/infra-control-v2")
from control_v2.broker import Broker
from infra_deploy.protocol import Rejected
b=Broker(mem=lambda:2559)
r={"v":2,"env":"staging","app":"personal-profile","op":"deploy"}
with b.global_lock():
    for op in ("deploy","rollback"):
        try:b.iot_real_reservation({**r,"op":op})
        except Rejected as e:assert "Insufficient available RAM" in str(e),str(e)
        else:raise AssertionError("Unsafe future profile mutation allowed")
    b.mem=lambda:2560
    b.iot_real_reservation(r)
print("PASS: installed exact future profile guard rejects 2559 MiB and accepts validated 2560 MiB; real stack caps unchanged")
PYGUARD
curl --noproxy '*' -fsS https://iot.techreview.io.vn/health | python3 -c 'import json,sys;assert json.load(sys.stdin)=={"mongo":True,"mqtt":True}'
[[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://profile.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$profile" ]]
sudo /usr/bin/python3 -I -B scripts/provision_real_iot.py export-ca > "$work/mqtt-ca.crt"
python3 - "$work/mqtt-ca.crt" <<'PYTLS'
import socket,ssl,sys
ctx=ssl.create_default_context(cafile=sys.argv[1])
with socket.create_connection(("127.0.0.1",8883),timeout=5) as sock:
 with ctx.wrap_socket(sock,server_hostname="iot.techreview.io.vn"):pass
print("PASS fixture MQTT TLS hostname/CA")
PYTLS
sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py
# Generic broker is restricted to profile while real IoT owns the public host.
sudo /usr/bin/python3 - "$repo" <<'PY'
import sys
sys.path.insert(0,sys.argv[1])
from control_v2.broker import Broker
from infra_deploy.protocol import Rejected
b=Broker()
assert b.spec["max_apps"]==1 and set(b.spec["aliases"])=={"personal-profile"}
try:b.handle({"v":2,"env":"staging","app":"iot-platform","op":"enroll","repo":"iot-platform","template":"web8080-v1"})
except Rejected:pass
else:raise AssertionError("generic demo enrollment unexpectedly allowed")
print("PASS: old generic alias denied during real ownership")
PY
sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --rollback --apply
[[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://iot.techreview.io.vn/ | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$before" ]]
[[ "$(curl --noproxy '*' -fsS -D - -o /dev/null https://profile.techreview.io.vn/health | awk 'tolower($0) ~ /^x-infra-staging-revision:/ {gsub(/\r/,"");print $2}')" == "$profile" ]]
docker volume inspect infra-iot-platform-real-v1_mongo infra-iot-platform-real-v1_mqtt >/dev/null
[[ "$(sudo sha256sum /usr/local/lib/infra-control-v2/control_v2/broker.py | awk '{print $1}')" == "$original_broker" ]]
[[ "$(docker ps -aq --filter label=com.docker.compose.project=infra-personal-profile-staging | sort)" == "$profile_ids" ]]
[[ -z "$(docker ps -q --filter label=com.docker.compose.project=infra-iot-platform-real-v1)" ]]
sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --rollback --apply
echo "PASS real Docker cutover, exact rollback and replay, profile unchanged; both real volumes retained. No real devices."
