#!/usr/bin/env python3
"""Exact administrator-approved warm profile release. Never changes host policy, DB, or other apps."""
import argparse
import os
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from control_v2.broker import Broker
from infra_deploy.protocol import Rejected, require, permitted_release

OLD = "1002ab66269c7784e0d04e6fd12a4818effb07ec"
NEW = {
    "release": "a7c7f8308adc96756a0f485aa5d067110416ca57",
    "images": {
        "web": "ghcr.io/peppa2k3/profile_personal/web@sha256:e563d96debbd826b2490056e77cf264babdb3ce739afa11fde0236760382c736",
        "migrate": "ghcr.io/peppa2k3/profile_personal/migrate@sha256:12c469b7f7eb48b8592f7300c12215c6e6c9d5a53c50ef22ca0e89d9e7e23b8d",
    },
}
APP = "personal-profile"
DOMAIN = "profile.techreview.io.vn"


def inspect(ctl, service, fmt):
    name = ctl.project + "-" + service + "-1"
    return ctl.docker.run(["inspect", "--type", "container", "--format", fmt, name], 20).strip()


def database(ctl):
    require(inspect(ctl, "db", "{{.State.Health.Status}}") == "healthy", "Profile DB unhealthy")
    return inspect(ctl, "db", "{{.Id}}"), inspect(ctl, "db", "{{json .Mounts}}")


def warm(ctl, release, db, *, seed):
    def unchanged():
        require(database(ctl) == db, "Profile DB identity or mounts changed")
    unchanged()
    ctl.prepare(release, check_space=False)
    # Stop the existing web before starting migration; never recreate db/initdb.
    ctl.compose(["stop", "web"], timeout=120)
    ctl.compose(["up", "-d", "--no-deps", "--no-build", "--pull", "never", "--force-recreate", "migrate"], timeout=120)
    deadline = time.monotonic() + 240
    while True:
        status = inspect(ctl, "migrate", "{{.State.Status}}:{{.State.ExitCode}}")
        if status == "exited:0":
            break
        require(not status.startswith(("exited:", "dead:")) and time.monotonic() < deadline, "Profile migration failed")
        time.sleep(2)
    require(inspect(ctl, "migrate", "{{.Config.Image}}") == release["images"]["migrate"], "Migration image mismatch")
    unchanged()
    print("PROFILE MIGRATION PASS", flush=True)
    if seed:
        ctl.compose(["run", "--rm", "--no-deps", "--pull", "never", "-T", "migrate",
                     "npm", "run", "portfolio:setup", "--", "--name", "Hải Đặng", "--apply"], timeout=300)
        print("PORTFOLIO CONTENT PASS", flush=True)
    print("PROFILE WEB START", flush=True)
    ctl.compose(["up", "-d", "--no-deps", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "240", "web"], timeout=300)
    require(inspect(ctl, "web", "{{.Config.Image}}") == release["images"]["web"], "Web image mismatch")
    ctl.check_route(ctl.spec["health_url"], ctl.spec["health_timeout"])
    unchanged()


def release(b):
    with b.global_lock():
        binding = b.enrolled(APP)
        require(binding == {"app": APP, "repo": "profile_personal", "template": "profile-pg-v1", "domain": DOMAIN}, "Unexpected profile binding")
        ctl = b.controller(binding)
        permitted_release(NEW, ctl.spec)
        with ctl.locked():
            state = ctl.load_state()
            cur = state["current"]
            require(cur is not None, "No previous verified profile release")
            db = database(ctl)
            if cur == NEW and state["pending"] is None:
                ctl.prepare(NEW, check_space=False)
                ctl.check_route(ctl.spec["health_url"], ctl.spec["health_timeout"])
                require(inspect(ctl, "web", "{{.Config.Image}}") == NEW["images"]["web"], "Web image mismatch")
                print("PROFILE V13 ALREADY HEALTHY")
                return
            require(cur["release"] == OLD and state["pending"] in (None, NEW), "Profile release journal differs from expected")
            b.check_routes(binding, True)
            if state["pending"] == NEW:
                # An interrupted earlier exact release: restore cached old app first.
                warm(ctl, cur, db, seed=False)
                state["pending"] = None
                ctl.save(state)
            ctl.prepare(cur, check_space=False)
            ctl.check_route(ctl.spec["health_url"], ctl.spec["health_timeout"])
            require(inspect(ctl, "web", "{{.Config.Image}}") == cur["images"]["web"], "Old web differs from verified release")
            # Existing reserve/disk check for ordinary warm profile operation only.
            b.resources(binding, False)
            try:
                ctl.prepare(NEW)
                ctl.pull()
            except BaseException:
                ctl.prepare(cur, check_space=False)
                raise
            state["pending"] = NEW
            ctl.save(state)
            print("PROFILE V13 UPDATING (database and other applications retained)", flush=True)
            try:
                warm(ctl, NEW, db, seed=True)
            except BaseException:
                try:
                    warm(ctl, cur, db, seed=False)
                    state["pending"] = None
                    ctl.save(state)
                    b.audit("profile-v13", APP, "rolled-back", NEW["release"])
                except BaseException as e:
                    raise Rejected("Profile rollback incomplete; exact pending journal retained") from e
                raise Rejected("Profile update failed; previous web restored")
            state["previous"], state["current"], state["pending"] = cur, NEW, None
            ctl.save(state)
            b.audit("profile-v13", APP, "success", NEW["release"])
            print("PROFILE V13 RELEASE PASS", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apply", required=True, action="store_true")
    p.parse_args()
    require(os.geteuid() == 0, "Administrator required")
    os.umask(0o077)
    release(Broker())


if __name__ == "__main__":
    try:
        main()
    except Rejected as exc:
        # Rejected messages are bounded, and Docker exceptions omit runtime secrets.
        print("Profile v1.3 refused or failed: " + str(exc), file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("Profile v1.3 refused or failed: " + type(exc).__name__, file=sys.stderr)
        sys.exit(1)
