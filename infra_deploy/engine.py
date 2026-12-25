"""Host-side convergence. No repository-supplied command, filesystem path or Compose file."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler
from .protocol import Rejected, decode, manifest, permitted_release, request, require, target

EMPTY = {"current": None, "previous": None, "pending": None}


def safe_path(path, uid, directory=False, private=False):
    info = path.lstat()
    mode = info.st_mode
    require((stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)) and info.st_uid == uid
            and not mode & 0o022 and (not private or not mode & 0o077), "Unsafe host file ownership or permissions")
    return path


def mkdir_private(path, uid):
    path.mkdir(mode=0o700, exist_ok=True)
    return safe_path(path, uid, directory=True, private=True)


def atomic_write(path, data):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".write-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


class Docker:
    def __init__(self, executable="/usr/bin/docker", config_dir="/etc/infra-deploy/docker", home="/root"):
        self.executable = executable
        self.env = {"PATH": "/usr/bin:/bin", "HOME": home, "DOCKER_CONFIG": config_dir,
                    "LANG": "C.UTF-8"}

    def run(self, args, timeout):
        try:
            result = subprocess.run([self.executable, *args], env=self.env, check=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=timeout, text=True)
            return result.stdout
        except (subprocess.SubprocessError, OSError) as exc:
            # Docker/config output could contain environment secrets; do not expose it.
            raise Rejected("Docker command failed; inspect private host logs/config") from exc


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def health(url, timeout):
    deadline = time.monotonic() + timeout
    opener = build_opener(ProxyHandler({}), NoRedirect())
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=min(5, max(0.1, deadline - time.monotonic()))) as response:
                if 200 <= response.status <= 299:
                    return
        except (OSError, ValueError):
            pass
        time.sleep(min(2, max(0, deadline - time.monotonic())))
    raise Rejected("HTTP health check did not become healthy")


def validate_compose(rendered, spec, release, project):
    services = rendered.get("services", {})
    expected = {**spec["static_images"], **release["images"]}
    require(set(services) == set(expected), "Compose services must match the manifest")
    for name, image in expected.items():
        service = services[name]
        require(service.get("image") == image, "Rendered image differs from authorized digest")
        require(not any(service.get(k) for k in ("build", "privileged", "devices", "device_cgroup_rules",
                                                 "cap_add", "container_name", "network_mode", "pid", "ipc")),
                "Disallowed Compose service privilege or host mode")
        require(service.get("mem_limit") and service.get("cpus") and service.get("pids_limit", 0) > 0,
                "Every service needs memory, CPU and PID limits")
        for port in service.get("ports", []):
            require(isinstance(port, dict) and port.get("host_ip") in ("127.0.0.1", "::1"),
                    "Only loopback host port bindings are permitted; use Traefik")
        for mount in service.get("volumes", []):
            require(isinstance(mount, dict) and mount.get("type") == "volume",
                    "Only named volumes are permitted in the v1 deployment policy")
    # Do not allow Compose to adopt existing shared volumes.
    for volume in rendered.get("volumes", {}).values():
        require(not volume.get("external") and volume.get("name", "").startswith(project + "_"),
                "External or cross-project volumes are not supported by v1")


class Controller:
    def __init__(self, app, environment, config_root, state_root, docker=None, probe=health, uid=0):
        self.app, self.environment = app, environment
        self.project = target(app, environment)
        self.uid = uid
        self.docker = docker or Docker()
        self.probe = probe
        base = safe_path(Path(config_root), uid, directory=True)
        directory = safe_path(base / app, uid, directory=True)
        self.config = safe_path(directory / environment, uid, directory=True)
        self.spec = manifest(decode(safe_path(self.config / "manifest.json", uid).read_bytes()))
        self.compose_file = safe_path(self.config / "compose.yml", uid)
        self.runtime = safe_path(self.config / "runtime.env", uid, private=True)
        # The state root is provisioned by the operator, not by a remote request.
        root = safe_path(Path(state_root), uid, directory=True, private=True)
        self.state = mkdir_private(mkdir_private(root / app, uid) / environment, uid)
        self.state_file = self.state / "state.json"
        self.release_env = self.state / "release.env"

    @contextlib.contextmanager
    def locked(self):
        fd = os.open(self.state / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Rejected("Another deployment is in progress") from exc
            yield

    def load_state(self):
        if not self.state_file.exists():
            return dict(EMPTY)
        value = decode(safe_path(self.state_file, self.uid, private=True).read_bytes())
        require(isinstance(value, dict) and set(value) == set(EMPTY), "Invalid release state")
        for release in value.values():
            if release is not None:
                permitted_release(release, self.spec)
        return value

    def save(self, state):
        atomic_write(self.state_file, json_bytes(state))

    def compose(self, args, timeout=120):
        return self.docker.run(["compose", "--project-name", self.project,
                                "--project-directory", str(self.config),
                                "--file", str(self.compose_file),
                                "--env-file", str(self.runtime),
                                "--env-file", str(self.release_env), *args], timeout)

    def prepare(self, release, check_space=True):
        permitted_release(release, self.spec)
        require(not check_space or shutil.disk_usage(self.state).free // (1024 * 1024) >= self.spec["minimum_free_mib"],
                "Insufficient free space for deployment")
        lines = [f'{self.spec["images"][name]["variable"]}={image}'
                 for name, image in sorted(release["images"].items())]
        atomic_write(self.release_env, ("\n".join(lines) + "\n").encode())
        try:
            config = json.loads(self.compose(["config", "--format", "json"]))
            validate_compose(config, self.spec, release, self.project)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            if isinstance(exc, Rejected):
                raise
            raise Rejected("Unable to validate rendered Compose configuration") from exc

    def pull(self):
        self.compose(["pull", "--quiet"], timeout=600)

    def apply(self):
        wait = self.spec["wait_timeout"]
        self.compose(["up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", str(wait)],
                     timeout=wait + 60)
        self.probe(self.spec["health_url"], self.spec["health_timeout"])

    def restore(self, state):
        current = state["current"]
        if current is None:
            # A newly registered project failed. Stop its services, retain data and journal.
            self.prepare(state["pending"], check_space=False)
            self.compose(["stop"], timeout=120)
            raise Rejected("First deployment incomplete; services stopped, operator recovery required")
        self.prepare(current, check_space=False)
        # Use cached last-good images (do not depend on registry during rollback).
        self.apply()
        state["pending"] = None
        self.save(state)

    def assert_new_project(self):
        query = ["--filter", f"label=com.docker.compose.project={self.project}"]
        for args in (["ps", "-aq"], ["volume", "ls", "-q"], ["network", "ls", "-q"]):
            require(not self.docker.run([*args, *query], 30).strip(),
                    "Project resources already exist without release state; operator review required")

    def handle(self, value):
        value = request(value, self.app, self.environment)
        with self.locked():
            state = self.load_state()
            if value["operation"] == "status":
                return {"project": self.project, **state}
            if state["pending"] is not None:
                self.restore(state)
            if value["operation"] == "rollback":
                require(state["previous"] is not None, "No previous verified release")
                candidate = state["previous"]
            else:
                candidate = {k: value[k] for k in ("release", "images")}
            permitted_release(candidate, self.spec)
            for known in (state["current"], state["previous"]):
                if known is not None and known["release"] == candidate["release"]:
                    require(known == candidate, "A release SHA cannot be reused with different images")
            if candidate == state["current"]:
                self.prepare(candidate, check_space=False)
                self.apply()
                return {"project": self.project, "status": "healthy", "current": candidate, "previous": state["previous"]}
            if state["current"] is None:
                self.assert_new_project()
            # Preflight and pull before recording the transaction: failures leave running containers unchanged.
            self.prepare(candidate, check_space=value["operation"] != "rollback")
            if value["operation"] != "rollback":
                self.pull()
            state["pending"] = candidate
            self.save(state)
            try:
                self.apply()
            except Exception as original:
                try:
                    self.restore(state)
                except Exception as rollback_error:
                    raise Rejected("Deploy failed; recovery incomplete, operator action required") from rollback_error
                raise Rejected("Deploy failed; previous verified release restored") from original
            state["previous"], state["current"], state["pending"] = state["current"], candidate, None
            self.save(state)
            return {"project": self.project, "status": "healthy", "current": candidate, "previous": state["previous"]}
