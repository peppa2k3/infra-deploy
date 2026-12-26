#!/usr/bin/env bash
# Disposable GitHub runner only. No live host, accounts or device credentials.
set -Eeuo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ ! -e /etc/infra-control-v2 ]]
repo="$PWD"
sudo install -d -m 0700 /etc/infra-control-v2
sudo /usr/bin/python3 -I -B - "$repo" <<'PY'
import sys,secrets,hashlib
sys.path.insert(0,sys.argv[1])
from scripts import provision_real_iot as p
from infra_deploy.engine import atomic_write
from control_v2 import model,iot_real_candidate as real
from control_v2.iot_real_release import APPROVED_RELEASE
import json
p.root_dir(p.ROOT.parent);p.root_dir(p.ROOT,create=True)
values={k:secrets.token_hex(32) for k in p.FIELDS};values["ADMIN_USER"]="iot-admin"
raw="".join(f"{k}={values[k]}\n" for k in p.FIELDS).encode()
p.parse_runtime(raw);p.install_once(p.ROOT/"runtime.env",raw)
p.install_once(p.ROOT/"runtime.sha256",(hashlib.sha256(raw).hexdigest()+"\n").encode())
policy=json.load(open(sys.argv[1]+"/examples/control/policy.json"))
policy["aliases"]["iot-platform"]={"repo":"iot-platform","template":"web8080-v1","domain":"iot.techreview.io.vn"}
policy["proxy"]["network"]="device-ci-proxy"
plan,_=real.compose_plan(model.policy(policy),APPROVED_RELEASE,public=True)
atomic_write(p.ROOT/"device-fixture-compose.json",model.data(plan))
PY
sudo /usr/bin/python3 -I -B scripts/provision_real_iot.py init --apply
docker network create device-ci-proxy >/dev/null
root=/etc/infra-control-v2/iot-real
sudo docker compose --project-name infra-iot-platform-real-v1 --project-directory "$root" \
  --env-file "$root/runtime.env" -f "$root/device-fixture-compose.json" up -d --wait --wait-timeout 180 mosquitto
name=infra-iot-platform-real-v1-mosquitto-1
before="$(docker inspect "$name" --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}')"
docker inspect "$name" --format '{{.Config.Image}}'
# The old pinned helper's literal image string differs: reproduce user's failure.
if sudo /usr/bin/python3 -I -B scripts/provision_real_iot.py add-device ci-esp32-01; then
  echo "Unexpected old helper accepted canonical image";exit 1
fi
sudo /usr/bin/python3 -I -B scripts/provision_iot_device.py add-device ci-esp32-01
sudo /usr/bin/python3 -I -B - "$repo" <<'PY'
import subprocess,secrets,socket,ssl,struct,sys,time
repo=sys.argv[1]
password=secrets.token_hex(32);device="ci-esp32-01"
cmd=["/usr/bin/python3","-I","-B",repo+"/scripts/provision_iot_device.py","add-device",device,"--apply","--password-stdin"]
subprocess.run(cmd,input=(password+"\n").encode(),check=True)
# MQTT 3.1.1 CONNECT over strict TLS, no actual control or telemetry commands.
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(cafile="/etc/infra-control-v2/iot-real/mqtt/certs/ca.crt")
def string(x):
    b=x.encode();return struct.pack("!H",len(b))+b
def packet(n):
    result=bytearray()
    while True:
        byte=n%128;n//=128
        result.append(byte|(128 if n else 0))
        if not n:return bytes(result)
def connect(password):
    payload=string(device)+string(device)+string(password)
    header=string("MQTT")+b"\x04\xc2"+struct.pack("!H",30)
    with socket.create_connection(("127.0.0.1",8883),timeout=5) as sock:
        with ctx.wrap_socket(sock,server_hostname="iot.techreview.io.vn") as tls:
            tls.sendall(b"\x10"+packet(len(header)+len(payload))+header+payload)
            raw=b""
            while len(raw)<4:
                part=tls.recv(4-len(raw))
                if not part:break
                raw+=part
            if raw==b"\x20\x02\x00\x00":tls.sendall(b"\xe0\x00")
            return raw
for _ in range(8):
    if connect(password)==b"\x20\x02\x00\x00":break
    time.sleep(1)
else:raise AssertionError("New credential not accepted after SIGHUP")
assert connect(secrets.token_hex(32)) in (b"\x20\x02\x00\x04",b"\x20\x02\x00\x05"),"Wrong credential unexpectedly accepted"
print("PASS new exact device credential authenticates over verified MQTT TLS; wrong password rejected")
PY
[[ "$(docker inspect "$name" --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}')" == "$before" ]]
if sudo /usr/bin/python3 -I -B scripts/provision_iot_device.py add-device ci-esp32-01; then
 echo "Duplicate device unexpectedly accepted";exit 1
fi
echo "PASS canonical production broker enrollment, no container restart, duplicate refused. No actual VPS devices."
