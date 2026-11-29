"""Qualify the companion environment stage in an isolated Incus project."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import time

from clusterctl import being_seed
from clusterctl.onboarding import CONVERSATION_PLAN_SCHEMA, OnboardingError, digest, private_directory
from clusterctl.onboarding_host import HostBackend, HostConfig
from clusterctl.onboarding_qualification import cleanup_disposable


def run(args):
    started = time.monotonic()
    deadline = started + args.timeout
    root = private_directory(args.state, create=True)
    grants = private_directory(root / "grants", create=True)
    plan = dict(schema=CONVERSATION_PLAN_SCHEMA, name=args.project, owner="fixture",
                seed_digest=digest({"project": args.project, "scope": "environment"}),
                release_digest=args.image, account_profile="fixture", browser=False)
    marker = digest(plan)
    selection = {"project": args.project, "pool": args.pool, "plan": plan}
    grant_file = grants / f"{args.project}.json"

    def incus(argv, *, timeout_seconds=30):
        remaining = min(timeout_seconds, deadline - time.monotonic())
        if remaining <= 0:
            raise OnboardingError("qualification_deadline_expired")
        argv = list(argv)
        if argv[0] == "init" or argv[:3] == ["storage", "volume", "create"]:
            if argv[0] == "init":
                argv += ["--config"]
            argv += [f"user.dm.onboarding-disposable={marker}"]
        command = ["incus", "--force-local"]
        if argv[0] != "query":
            command += ["--project", args.project]
        elif argv[1].startswith(("/1.0/storage-pools/", "/1.0/instances/")):
            argv[1] += "?project=" + args.project
        try:
            return subprocess.run([*command, *argv],
                                  capture_output=True, check=True, text=True, timeout=remaining).stdout
        except subprocess.TimeoutExpired:
            raise OnboardingError("qualification_deadline_expired") from None
        except subprocess.CalledProcessError:
            raise OnboardingError("qualification_incus_refused") from None

    def read(path):
        return json.loads(incus(["query", path + "?project=" + args.project]))

    with being_seed._locked(root):
        project = json.loads(incus(["query", "/1.0/projects/" + args.project]))
        profile = read("/1.0/profiles/default")
        if (project["config"].get("features.profiles") != "true"
                or project["config"].get("features.storage.volumes") != "true"
                or project["config"].get("features.images") != "false"
                or profile["devices"] or profile["config"]):
            raise OnboardingError("qualification_isolated_empty_profile_required")
        selection_file = root / "selection.json"
        if selection_file.exists():
            if being_seed._read(selection_file) != selection:
                raise OnboardingError("qualification_selection_changed")
        elif args.cleanup:
            raise OnboardingError("qualification_selection_required")
        else:
            being_seed._write(selection_file, selection)
        grant = dict(schema="cluster-onboarding-host-grant/v1", plan=plan, revoked=False)
        if not grant_file.exists() and not args.cleanup:
            being_seed._write(grant_file, grant)

        backend = HostBackend(
            HostConfig(root, grants, args.image, args.image, args.image,
                       args.pool, "default", 1, qualification=True,
                       instance_type="virtual-machine"),
            run=incus,
        )
        if not backend.authorize(plan, marker):
            raise OnboardingError("qualification_grant_changed")
        instances, volumes = backend._inventory()
        if any(row["name"] != backend.instance(plan)
               or row["config"].get("user.dm.onboarding-disposable") != marker
               for row in instances):
            raise OnboardingError("qualification_foreign_instance")
        for volume in volumes:
            if volume["type"] != "custom":
                continue
            name = backend.instance(plan) + "-home"
            if (volume["name"] != name or json.loads(incus(["query", f"/1.0/storage-pools/{args.pool}/volumes/custom/{name}"]))
                    ["config"].get("user.dm.onboarding-disposable") != marker):
                raise OnboardingError("qualification_foreign_volume")

        if args.cleanup:
            cleanup_disposable(backend, plan)
            result = {"state": "retired", "elapsed_seconds": time.monotonic() - started}
            being_seed._write(root / "retirement.json", result)
            return result

        observed = backend.observe(plan, "environment", marker)
        provisioned = observed.state == "absent" and observed.safe_to_execute
        if provisioned:
            backend.execute(plan, "environment", marker)
            observed = backend.observe(plan, "environment", marker)
        if observed.state != "complete":
            raise OnboardingError("qualification_environment_unverified")
        result = {"state": "complete", "scope": "environment", "observation": observed.facts,
                  "provisioned": provisioned, "elapsed_seconds": time.monotonic() - started}
        receipt = root / "environment.json"
        if provisioned or not receipt.exists():
            being_seed._write(receipt, result)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, help="dedicated empty qualify-* project")
    parser.add_argument("--image", required=True, help="existing local VM image fingerprint")
    parser.add_argument("--pool", required=True)
    parser.add_argument("--state", type=Path, required=True, help="private per-run state directory")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--cleanup", action="store_true")
    args = parser.parse_args()
    if (not re.fullmatch(r"qualify-[a-z0-9-]{1,21}", args.project)
            or not re.fullmatch(r"[a-f0-9]{64}", args.image)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", args.pool)
            or not args.state.is_absolute() or not 1 <= args.timeout <= 600):
        parser.error("a dedicated project, pinned image, and bounded private state are required")
    os.umask(0o077)
    try:
        print(json.dumps(run(args), sort_keys=True))
    except OnboardingError as error:
        print(json.dumps({"state": "incomplete", "scope": "environment", "reason": str(error)}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
