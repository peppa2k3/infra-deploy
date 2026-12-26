# Real IoT controlled maintenance migration and rollback

The existing IoT alias is a simple web demo. Do **not** send the real image to
that generic alias: the real app needs private Mongo/MQTT dependencies and
unique credentials. This admin-only migration uses the exact published image
tested in the application release CI:
`772585bad64c7da8f5da53bdd0aaf1b6ae79ae2b`,
`ghcr.io/peppa2k3/iot-platform@sha256:83d545c7ee87b7681ad2831f62f2aa8f7e33fa4693091fbd2f886b38f53bdb7c`.

## Phase-aware, hard-cap admission

This is a **maintenance cutover**, with a brief outage of the existing
read-only IoT demo only. Unlike the overlap edition, it never runs the demo
at the same time as the new private real stack. Existing profile and other
services are not stopped, restarted or reconfigured.

| Component | RAM MiB | mCPU |
|---|---:|---:|
| Profile web and PostgreSQL (always running) | 832 | 1050 |
| Profile initdb and migration jobs (completed, not running) | 448 | 500 |
| Existing IoT demo (stopped before new services start) | 192 | 250 |
| Real MongoDB | 512 | 150 |
| Real app | 192 | 200 |
| Real Mosquitto | 64 | 100 |
| Real stack total | 768 | 450 |
| Maintenance/real steady caps (profile active + real) | 1600 | 1500 |
| Future profile full peak + real | 2048 | 2000 |

The admin must have **at least 2112 MiB MemAvailable** (1600 hard caps +
512 reserve), at least 2 logical CPUs, and at least 6144 MiB free space
assuming the original 4096 MiB storage reserve. The original configured
reserve is never reduced. The script verifies all exact profile/demo
images, settled state, per-service Docker configuration and actual kernel
cgroup memory/CPU limits. The two profile one-shot services must be present,
finished successfully and never restart automatically. Admission is checked
before staging, after the image pulls and again after the demo stops, while
holding the global broker lock. Current RAM or swap is not credited.

The old generic broker cannot be allowed to start new profile migration jobs
during or after cutover without reserving the real IoT capacity. Under the
same lock, before any real service starts, this release atomically installs
an exact restrictive guard into that one broker file. It reloads the policy
under the lock, validates the real stack caps, and requires the full future
profile peak of **2560 MiB available RAM** and 2000m CPU for profile
deploy/rollback. It refuses mutations with incomplete/unknown IoT state.
Existing profile continues to serve requests and status remains available.
A low-memory VPS can serve both apps, but future profile deploy or rollback
may be refused until capacity is increased. No new remote privileges, no
arbitrary commands, no other broker/template changes. The original exact
broker is restored on verified rollback to demo.

## Admin commands

Use only the exact infrastructure commit whose isolated Docker maintenance
success **and failure recovery** jobs passed. No live deployment is
performed by CI.

    sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py

The dry run checks current capacity, all exact project identities, route
and port ownership, and refuses any drift. No secrets are requested or
settings changed. If it passes, review 8883/TCP ingress at the provider
firewall and explicitly approve the temporary **IoT demo only** outage:

    sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --apply --approve-public-mqtt --approve-demo-downtime

If unprovisioned, a reviewed helper creates unique root-owned secrets and
MQTT CA/certificate; paste or type a generated 64-hex admin password in
the hidden prompt from a password manager. Never send passwords/private
keys in chat. Record the admin password locally.

The command stages immutable images first, saves a recovery journal,
installs the narrow future-capacity guard, archives exact demo metadata and
stops only the demo. It starts the candidate privately, checks resource
limits, service isolation and authenticated owner/API health before
activating the HTTPS route and fixed direct MQTT/TLS port 8883. Mongo 27017
and plaintext MQTT 1883 remain internal. The dedicated real volumes are
not removed. The existing HTTPS profile route and exact profile containers
are verified; no DNS, provider firewall, SSH or Traefik daemon settings are
changed. Confirm the TCP8883 ingress rule at VPS provider separately.

If the candidate fails or new capacity check fails after the stop, the
transaction automatically withdraws the candidate and restores the exact
demo metadata, router, policy and original broker. After interruption, or
to return deliberately to the demo:

    sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --rollback
    sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --rollback --apply

Rollback uses the exact recorded immutable journal, never arbitrary incoming
images. Privately retained real Mongo/MQTT volumes survive rollback. Do not
delete volumes/metadata or bypass a refusal to force a deployment. This
tool handles the first real cutover and recovery; subsequent real IoT image
rollouts require a separate reviewed typed release path.

## Retry after a verified rollback

If a migration failed and the demo has been restored, first confirm the last
apply output. Run the explicit, journalled rollback if needed. Do not remove
or edit any journal, named volume, secret, or Compose configuration.

    sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --retry

Retry is a read-only preview unless `--apply` is supplied. It requires an
exact terminal `rolled_back` journal and validates the original broker,
profile/demo, stopped isolated candidate resources, fixed plans, pinned
images, provisioned secrets, and the original phase capacity/route/port
guards. If it passes, after informed approval of the same demo-only
maintenance outage and MQTT TLS exposure:

    sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --retry --apply --approve-public-mqtt --approve-demo-downtime

The previous rollback journal is archived root-only before the new
attempt. This retries the same exact image, preserving credentials and
real data; it never adopts arbitrary resources. If it fails, the exact
demo is restored again. Failure output includes a bounded phase and
candidate state/health/exit/OOM flags, not credentials or raw logs.

## Existing rolled-back legacy DNS candidate

The qualified-DNS candidate avoids shorthand `mongo` and `mosquitto` names
on a shared network. It targets the exact project container names, which
remain on the private IoT network. The app release and its fixed plan are
reviewed together; no other workload, DB role, TLS key or resource cap changes.

For an existing **legacy** `rolled_back` journal and stopped candidate, first
preview the stopped-app transition:

    sudo /usr/bin/python3 -I -B scripts/upgrade_iot_dns_candidate.py

If validation passes, the administrator may apply the upgrade. It pulls the
new reviewed digest and recreates only the stopped stateless app without
starting it. Original Mongo/MQTT container identities, mounts, secrets and
volume data are preserved. The prior rollback journal remains in the
root-only DNS transition journal. Demo and profile continue to serve.

    sudo /usr/bin/python3 -I -B scripts/upgrade_iot_dns_candidate.py --apply

Then use the normal `--retry` preview followed by the explicitly approved
`--retry --apply --approve-public-mqtt --approve-demo-downtime`. If an upgrade
is interrupted, retry its exact `--apply` command; if returning to the
legacy stopped deployment is necessary, use that tool's `--apply --rollback`
**before** running the cutover retry. While the upgrade journal is partial,
ordinary migration refuses to consume mixed metadata.
