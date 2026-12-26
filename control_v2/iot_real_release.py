"""Exact release published after the capped TLS/browser/integration CI and anonymous hash verification."""
LEGACY_RELEASE = {
    "release": "772585bad64c7da8f5da53bdd0aaf1b6ae79ae2b",
    "images": {"app": "ghcr.io/peppa2k3/iot-platform@sha256:83d545c7ee87b7681ad2831f62f2aa8f7e33fa4693091fbd2f886b38f53bdb7c"},
}
# DNS-qualified exact release from passing capped real integration and anonymous GHCR digest verification.
APPROVED_RELEASE = {"release":"6f661733c1d45c3854e77773d57a218db707989c","images":{"app":"ghcr.io/peppa2k3/iot-platform@sha256:761e9e07df47b4b2c4e4683785b233bb861d729134cbf4e3923ca8fcc0a097a2"}}
REVIEWED_RELEASES = (LEGACY_RELEASE, APPROVED_RELEASE)
