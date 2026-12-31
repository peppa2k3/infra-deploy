# Move the two legacy workloads to the existing deploy account

The account `deploy` is already in Docker's root-equivalent group. No extra SSH key, sudo rule, group or account is required.

One-time administrator operation: run `sudo /usr/bin/python3 -I -B scripts/handoff_managed_apps.py --apply` from the reviewed release. It verifies the existing Profile v1.3 and IoT v1.6, copies only app-local Compose templates, runtime environment and release metadata to a private, deploy-owned directory on the same VPS. The existing root control broker is then frozen for both apps. It tests Compose as the deploy user and checks that all existing container IDs and mounts are unchanged. Do not use old profile/IoT root release scripts after handoff.

The private infra-control workflow dispatches operations to the deploy-owned runner. Status is read-only; normal releases use immutable digest references. Profile updates only the migrate and web containers (existing DB retained), IoT updates the app and optionally provisioner only (MongoDB and Mosquitto retained); public readiness and unchanged persistent container identity are checked. Use forward-compatible migrations; no database deletion or automated data restore. For a failed/interrupted release, use the explicit pending recovery operation; inspect outcome before retry.

Existing host-managed TLS files and configuration bind paths remain unchanged. Docker resolves these fixed read-only bind paths; deploy does not need to read or export private TLS material. Host system actions such as SSH daemon, firewall and certificate rotation remain distinct from application deployment. Normal Compose projects still use the existing universal deploy dispatcher.

Future image requests:
```json
[{"op":"status","app":"personal-profile"},{"op":"status","app":"iot-platform"}]
```
Deploy intent has keys `op:"deploy"`, `app`, `expected` (current release SHA), and `candidate:{"release":"<full SHA>","images":{...}}`. Submit only after review/approval. Recovery has `op:"recover"`, `app`, and `expected`. Do not export runtime secrets or pass arbitrary host commands to the workflow. Deployment rights are already granted by Docker membership.
