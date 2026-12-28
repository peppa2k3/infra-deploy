# IoT v1.4 owner-managed deployment

This release is a one-time narrowly scoped migration of the existing healthy
v1.3 IoT deployment at `iot.techreview.io.vn`. It is **not** generic VPS access.
The original v1.3 release grant remains consumed; no broad SSH, Docker group,
shell, firewall, DNS, unrelated workload or profile change is authorized.

## Preflight and one independent enrollment

Checkout the exact reviewed infra commit containing the pinned app and
provisioner public digests; both must pass actual Docker qualification and
this repository's success/rollback migration workflows. The existing VPS
administrator executes only these commands from that clean checkout:

```sh
sudo /usr/bin/python3 -I -B scripts/migrate_iot_v14.py
sudo /usr/bin/python3 -I -B scripts/enroll_iot_v14_remote.py
sudo /usr/bin/python3 -I -B scripts/enroll_iot_v14_remote.py --apply --approve-pinned-iot-v14
```

First two commands are read-only previews. The third creates the new locked
system account `infra-ci-iot-v14`, verifies and reuses the existing CI public
key, installs exact hashed root-owned artifacts and fixed command-only sudo
rules. It deploys no workload. No private key, owner password or MQTT secret
is copied into chat or GitHub. The existing private control repository uses
its existing pinned SSH host key and CI secrets. Status is read-only. One
approved deployment attempt may run; duplicate success returns the already
verified state, not a second rollout.

## State transition

- Verify the exact prior release, original policy/marker, current profile,
  real Docker identities, MQTT CA/config, runtime secret hash and capacity.
- Pull exact reviewed immutable images; install separate immutable dynamic
  broker config plus independent provisioner manager password and API token
  in root-only files. Preserve the static credential file, CA, JWT, owner DB
  and existing Mongo/MQTT named volumes byte-for-byte.
- Stop only IoT API and MQTT; Mongo remains the same running container.
  Initialize DynSec once from exact encoded legacy password hashes, no
  overwrite. Start private candidate with no public route or port; check
  readiness, owner in Mongo, unauthenticated session guard, actual mounts,
  network and hard resource caps.
- Before opening the unchanged HTTPS/8883 ingress, persist the commit barrier.
  A pre-barrier failure restores old IoT app/broker and verifies old route.
  After the barrier, static credential rollback can resurrect a revoked
  account and is forbidden. Explicit local administrator recovery proceeds
  forward only, preserving the dynamic credential store. A failed remote
  attempt is not automatically retried.
- Install the exact new profile reservation guard; profile remains independently
  controlled and any future profile mutation must satisfy capacity and exact
  four-service IoT health/caps.

No real ESP32 or physical output is used in the isolated CI fixture. The
host must satisfy measured resource guards. Current v1.4 hard cap is 832 MiB
and 450m CPU, with the existing 512 MiB reserve and profile steady 832 MiB
cap; full profile peak requires 2624 MiB available. No swap credit or
automatic resource cleanup.

## Operator recovery

Use `sudo /usr/bin/python3 -I -B scripts/migrate_iot_v14.py --status` for exact
state. If a partial migration occurs, inspect the bounded root-only
`v14-state.json` phase and `v14-last-failure.json` diagnostic. Do not delete
journals or the DynSec file, do not edit the previous static passwd, and do
not independently recreate the Mongo volume. Local explicit recovery
`--recover` respects the commit barrier. The remote forced-command account
can never invoke recovery or arbitrary commands.

After completion, ordinary device registration, rotation, revocation,
onboarding/public CA, users and audit are managed in the web UI; no recurring
VPS SSH visits are required for those actions. Future app-only rollouts are a
separate reviewed grant, not authorized by this one-shot enrollment.
