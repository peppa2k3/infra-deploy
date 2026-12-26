# Real IoT admin migration and rollback

The installed demo alias `iot-platform` is still a web8080-v1 application. Do not
submit the real image to that alias. It intentionally lacks runtime credentials
and dependencies. The generic control engine forbids public host port bindings
and bind mounts. This branch does not alter that restriction, its installed
broker files, SSH permissions, or the control policy. The read-only preflight and renderer remain separate from the dedicated root-only migration transaction. The restricted generic SSH broker is unchanged.

## Resources and gates

| Component | RAM MiB | mCPU |
|---|---:|---:|
| MongoDB | 512 | 150 |
| App (HTTP+API on 8080) | 192 | 200 |
| Mosquitto | 64 | 100 |
| Real stack | 768 | 450 |
| Existing managed profile | 1280 | 1550 |
| Combined | 2048 | 2000 |

The installed managed quota is 1536 MiB/2000m. Real operation will require a
deliberate admin-only migration to exactly 2048 MiB/2000m; do not lower profile
limits. With its 512 MiB reserve, conservative available RAM is 2560 MiB.
Disk margin: minimum free storage plus 2048 MiB for isolated candidate/rollback.
The previous host measurement does **not** meet the RAM guard. Preparing a private candidate while the demo remains active temporarily caps at 2250m CPU and 2240 MiB managed RAM, so overlap preflight additionally requires 3+ logical CPUs and 2752 MiB available RAM. Two-CPU maintenance cutover would require an explicitly authorized downtime window and separate tested recovery plan, which this candidate does not implement. Recommend 4 CPU/6–8 GiB RAM before provisioning.

The fixed review model in `control_v2/iot_real_candidate.py` returns a private
candidate by default. It uses immutable upstream Mongo/Mosquitto digests and a
single app digest under ghcr.io/peppa2k3/iot-platform. Named volumes are
exclusive to the new project `infra-iot-platform-real-v1`. No external
ports/Traefik labels in private candidate. A reviewed public form adds only
MQTT TLS 8883 and the exact Traefik route to 8080. TCP 1883 and 27017 remain
unpublished. Mongo init grants readWrite on iot only to app; broker configuration
directory is mounted read-only, individual cert/key files read-only, never the
CA signing key. Credentials are provisioned separately by admin in
`/etc/infra-control-v2/iot-real/`, not sent in a control intent.

Run **read-only** on the VPS after checkout of this branch's exact reviewed
commit:

    sudo /usr/bin/python3 -I -B scripts/preflight_control_iot_real.py

It validates exact installed files and marker, the expected demo digest and
journal, profile compatibility, quotas/capacity, route/port conflict, absence
of candidate resources, and prepared credentials/config ownership. It does not
modify any file or start/stop any workload. Refusal is a blocker, not instruction
to bypass the guard.

## Required next-stage admin migration design (not yet implemented/approved)

1. Freeze typed control operations under the broker's existing global lock.
   Re-run preflight and backup exact installed broker/policy/marker, both app
   binding directories, runtime checksums and release journals into root-only
   storage. Keep profile and legacy services unchanged. Do not export secrets.
2. Install a narrowly-scoped migration journal, with expected old hashes and
   candidate digest, before changing anything. Rollback must use those exact
   hashes and the retained demo image, not mutable tags. Preserve all volumes.
3. With sufficient *temporary* headroom, run the private candidate with
   disposable generated credentials and separate named volumes; verify app
   health, Mongo authenticated app role, MQTT TLS and ACL, simulator,
   negative-auth, resource ceilings and actual HTTP session. Stop candidate;
   remove only its explicitly identified disposable resources. Never remove
   real data or existing demo/profile volumes.
4. Before cutting over, repeat preflight in the same locked transaction. The
   live project must remain distinct from demo and candidate fixtures. Start
   real services privately, with production provisioned credentials and
   dedicated persisted volumes. Verify readiness independently. Only now
   stop the exact managed demo web container and expose the reviewed TLS port
   and Traefik route; inspect HTTPS and MQTT cert/health and a synthetic device.
5. Commit journal/policy/install marker and binding transition **only as a
   recoverable transaction** after route validation. Future typed operations
   must reserve the real stack’s 768 MiB/450m and app slot even if its old binding
   is archived; deny concurrent generic enrollment/deploy for this domain and
   project. Operations must be restricted to the reviewed real-app template and exact image
   namespace; the original generic broker must not be loosened globally.
6. Inject failure at every step in isolated Docker and SSH fixture before real
   use. On failure stop only real services, withdraw real labels/port, restore
   the exact demo release and route, and restore prior metadata under lock, including the old profile-compatible policy and original demo binding/journal. Verify the restored demo image fingerprint and profile HTTPS before unfreezing the control plane.
   Keep real Mongo/MQTT state on disk; no volume deletion. Prove the profile
   stays healthy throughout, repeated migration and rollback are idempotent,
   and no mixed demo/real journal is accepted.

The dedicated migration command has a pinned real image verified by the application release CI:
`772585bad64c7da8f5da53bdd0aaf1b6ae79ae2b`,
`ghcr.io/peppa2k3/iot-platform@sha256:83d545c7ee87b7681ad2831f62f2aa8f7e33fa4693091fbd2f886b38f53bdb7c`.
Only use the specific infra commit whose **isolated Docker migration and rollback** CI passed. No live VPS deployment has been performed by the branch.

## One admin command after the VPS meets overlap admission

In the pinned trusted infra checkout (root-only admin account, not the restricted CI account):

```sh
sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py
```

Dry run checks current exact profile+demo, capacity and route/port; it does not ask for secrets or modify the server.

If and only if that passes, the admin has reviewed the fixed 8883/TCP ingress at the provider firewall, and approves the public MQTT listener:

```sh
sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --apply --approve-public-mqtt
```

The exact pinned app release is embedded (no tag or arbitrary Compose input). For first provisioning the command invokes a reviewed helper with a hidden `iot-admin` 64-hex password prompt; keep that generated password in a password manager. Other credentials/CA remain root-owned. Private candidate must pass image identity, all resource/network checks and authenticated API health/owner before public activation. Generic policy is narrowed to the existing profile reservation while the separate real controller owns the IoT domain; no new generic app slot until a capacity review. The demo's exact binding and journal are archived root-only, its container is stopped but not deleted. Public health checks include image marker, Mongo/MQTT readiness and certificate trust, and profile is rechecked. No SSH/sudo permissions increased. Never use the old generic demo intent to deploy the real image.

If a migration fails, inspect the admin result. Automatic rollback withdraws real services, restores exact demo metadata/container/route, then restores old policy; both real data volumes are preserved. After a crash, or for a deliberate return to demo:

```sh
sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --rollback
sudo /usr/bin/python3 -I -B scripts/migrate_iot_real.py --rollback --apply
```

Rollback only uses the immutable journal (no input image or arbitrary path). If recovery refuses unknown file/container drift, stop and review locally; do not delete volumes/markers or manually forge the journal. This tool handles first cutover/restore of this release, not future remote update admission; a separately reviewed typed release workflow is needed for subsequent real IoT digest updates. The current demo remains active until successful admin migration.
