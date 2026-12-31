"""clusterctl command-line interface.

Read commands (side-effect free): ``list``, ``status <name>``,
``config-show`` — all with ``[--json]``.

Lifecycle mutations (issue #11): ``create``, ``start``, ``stop``,
``restart``, ``logs``, ``destroy-plan``. Mutations write to the state
dir (spec, idempotency store, locks, audit log) and apply admission,
idempotency, locking, and audit contracts — see
``clusterctl.lifecycle``.

Exit codes:
    0  success
    2  usage error (argparse)
    3  not found (unknown/undeclared instance name)
    6  conflict (duplicate name, idempotency-key reuse, lock held)
    10 internal error (config/spec/incus failures, bugs)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

from . import audit, being_seed, distributed_rebirth, lifecycle, rebirth, recovery_rebirth
from .adapters import IncusAdapter, IncusError
from .config import Config, ConfigError, load_config
from .inventory import SpecError, find_record, load_specs, reconcile

EXIT_OK = 0
EXIT_NOT_FOUND = 3
EXIT_CONFLICT = 6
EXIT_INTERNAL = 10

DEFAULT_CONFIG_PATH = Path("configs/clusterctl.yaml")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clusterctl",
        description="daimon-cluster fleet state CLI",
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="path to clusterctl-config/v1 YAML (default: %(default)s)",
    )
    parser.add_argument(
        "--state-dir",
        default=None,
        help="override state_dir from the config (used by tests)",
    )
    parser.add_argument(
        "--actor",
        default="clusterctl-cli",
        help="actor recorded in audit events (default: %(default)s)",
    )
    parser.add_argument(
        "--request-id",
        default=None,
        help="caller request id recorded in audit events (clusterd "
        "X-Request-Id passthrough, issue #19)",
    )
    parser.add_argument(
        "--action-digest",
        default=None,
        help="confirmation action digest recorded in audit events "
        "(clusterd cluster-confirmation/v1 passthrough, issue #19)",
    )
    parser.add_argument(
        "--approved-target-state-hash",
        default=None,
        help=argparse.SUPPRESS,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="list all instances with reconciled state")
    p_list.add_argument(
        "--json",
        action="store_true",
        help="emit JSON array of instance-status/v2 records",
    )

    p_status = sub.add_parser("status", help="show one instance's reconciled status")
    p_status.add_argument("name", help="instance name")
    p_status.add_argument(
        "--json", action="store_true", help="emit a single instance-status/v2 record"
    )

    p_cfg = sub.add_parser("config-show", help="show the resolved clusterctl config")
    p_cfg.add_argument("--json", action="store_true", help="emit config as JSON")

    p_rec = sub.add_parser(
        "reconcile",
        help="cross-check audit trail vs specs vs incus (read-only, issue #19)",
    )
    p_rec.add_argument(
        "--json",
        action="store_true",
        help="emit the clusterctl-reconcile-report/v1 JSON",
    )

    p_repair = sub.add_parser(
        "repair",
        help="resume one exact journaled mutation with bounded policy",
    )
    p_repair.add_argument("--operation-id", required=True, dest="operation_id")
    p_repair.add_argument("--json", action="store_true", help="emit JSON")

    def _mutation(name, help_text):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("name", help="instance name")
        p.add_argument(
            "--idempotency-key",
            default=None,
            help="uuid; retry with the same key replays the cached result",
        )
        p.add_argument("--json", action="store_true", help="emit JSON")
        return p

    p_create = sub.add_parser(
        "create", help="declare and create a new instance (stopped)"
    )
    p_create.add_argument("name", help="instance name")
    p_create.add_argument(
        "--species", required=True, help="species tag recorded in the spec"
    )
    p_create.add_argument(
        "--image",
        default=lifecycle.DEFAULT_IMAGE,
        help="image alias (default: %(default)s)",
    )
    p_create.add_argument(
        "--idempotency-key",
        required=True,
        help="uuid; retry with the same key replays the cached result",
    )
    p_create.add_argument("--json", action="store_true", help="emit JSON")

    _mutation("start", "start a declared instance")
    p_stop = _mutation("stop", "stop a declared instance")
    p_stop.add_argument(
        "--timeout",
        type=int,
        default=lifecycle.STOP_DEFAULT_TIMEOUT,
        help="graceful stop timeout in seconds (default: %(default)s)",
    )
    _mutation("restart", "restart a declared (running) instance")
    p_park = _mutation(
        "park",
        "park a declared daimon's writers (SIGSTOP hermes, issue #23); "
        "with --handoff, full verified checkpoint manifest ceremony "
        "(issue #28)",
    )
    p_park.add_argument(
        "--handoff",
        action="store_true",
        help="run the handoff park ceremony (checkpoint "
        "manifest + resource-fence transition) instead of the "
        "writer-quiesce park",
    )
    p_park.add_argument(
        "--abandon-critical",
        action="store_true",
        dest="abandon_critical",
        help="human abandonment of critical jobs; recorded "
        "in the manifest with the actor — never silent",
    )
    _mutation("wake", "wake a parked daimon (SIGCONT hermes, issue #23)")
    p_wake = sub.choices["wake"]
    p_wake.add_argument(
        "--handoff",
        action="store_true",
        help="run the M7 handoff wake ceremony (verified "
        "checkpoint re-entry + new fence, issue #29) "
        "instead of the writer-resume wake",
    )
    p_transfer = _mutation(
        "transfer",
        "same-host embodiment relocation (issue #29): parked source -> new "
        "container with verified checkpoint + new fence",
    )
    p_transfer.add_argument(
        "--to",
        required=True,
        dest="to",
        help="new instance name for the relocated embodiment",
    )

    p_logs = sub.add_parser(
        "logs", help="fetch instance logs (bounded, secrets redacted)"
    )
    p_logs.add_argument("name", help="instance name")
    p_logs.add_argument(
        "--lines",
        type=int,
        default=lifecycle.LOGS_DEFAULT_LINES,
        help=f"max lines (default: %(default)s, max {lifecycle.LOGS_MAX_LINES})",
    )
    p_logs.add_argument("--json", action="store_true", help="emit JSON")

    p_dp = sub.add_parser(
        "destroy-plan", help="print the destroy plan for an instance (plan only)"
    )
    p_dp.add_argument("name", help="instance name")
    p_dp.add_argument(
        "--delete-volumes",
        action="store_true",
        help="include volume deletion in the plan",
    )
    p_dp.add_argument("--json", action="store_true", help="emit JSON")

    p_snap = sub.add_parser("snapshot", help="quiesced snapshots (issue #14)")
    snap_sub = p_snap.add_subparsers(dest="snapshot_command", required=True)
    p_sc = snap_sub.add_parser(
        "create",
        help="quiesce (park+checkpoint), capture, verify, then write backup manifest",
    )
    p_sc.add_argument("name", help="instance (daimon) name")
    p_sc.add_argument(
        "--timeout-s",
        type=int,
        default=30,
        dest="timeout_s",
        help="quiesce timeout in seconds (default: %(default)s)",
    )
    p_sc.add_argument(
        "--idempotency-key",
        required=True,
        help="uuid; retry with the same key replays the cached result",
    )
    p_sc.add_argument("--json", action="store_true", help="emit JSON")

    p_rebirth = sub.add_parser(
        "rebirth-install",
        help="install one root-authorized fresh Matrix embodiment, stopped",
    )
    p_rebirth.add_argument(
        "--package-dir", required=True, help="owner-only activated target package"
    )
    p_rebirth.add_argument(
        "--peer",
        action="append",
        required=True,
        metavar="EMBODIMENT_ID=RUNTIME_ROOT",
        help="exact existing peer set; repeat once per active embodiment",
    )
    p_rebirth.add_argument("--idempotency-key", required=True)
    p_rebirth.add_argument("--json", action="store_true", help="emit JSON")

    p_rollout = sub.add_parser(
        "rebirth-rollout-create",
        help="derive one custody-free content-addressed rollout bundle",
    )
    p_rollout.add_argument("--package-dir", required=True)
    p_rollout.add_argument("--output", required=True)
    p_rollout.add_argument("--json", action="store_true", help="emit JSON")

    p_peer_apply = sub.add_parser(
        "rebirth-peer-apply",
        help="apply a public rollout to this host and require daemon restart",
    )
    p_peer_apply.add_argument("--rollout", required=True)
    p_peer_apply.add_argument("--embodiment-id", required=True)
    p_peer_apply.add_argument("--runtime-root", help="owner-selected existing native runtime; never copied")
    p_peer_apply.add_argument("--json", action="store_true", help="emit JSON")

    p_peer_ack = sub.add_parser(
        "rebirth-peer-ack",
        help="authenticate the restarted peer and emit its rollout acknowledgement",
    )
    p_peer_ack.add_argument("--rollout", required=True)
    p_peer_ack.add_argument("--embodiment-id", required=True)
    p_peer_ack.add_argument("--runtime-root", help="must match the retained native predecessor binding")
    p_peer_ack.add_argument("--json", action="store_true", help="emit JSON")

    p_target = sub.add_parser(
        "rebirth-target-install",
        help="install target-only custody, stopped behind the acknowledgement gate",
    )
    p_target.add_argument("--package-dir", required=True)
    p_target.add_argument("--rollout", required=True)
    p_target.add_argument("--idempotency-key", required=True)
    p_target.add_argument("--json", action="store_true", help="emit JSON")

    p_admit = sub.add_parser(
        "rebirth-target-admit",
        help="record the exact all-predecessor acknowledgement set",
    )
    p_admit.add_argument("--rollout", required=True)
    p_admit.add_argument("--ack", action="append", default=[])
    p_admit.add_argument(
        "--unconfirmed",
        action="append",
        default=[],
        metavar="EMBODIMENT_ID",
        help="an active participant that does not answer; it confirms when it returns",
    )
    p_admit.add_argument("--json", action="store_true", help="emit JSON")

    p_confirmations = sub.add_parser(
        "rebirth-target-confirmations",
        help="show which participants have not confirmed this body's enrollment",
    )
    p_confirmations.add_argument("--embodiment-id", required=True)
    p_confirmations.add_argument(
        "--rollout-output", help="also write the signed rollout, for the first one that returns"
    )
    p_confirmations.add_argument("--json", action="store_true", help="emit JSON")

    p_recovery_export = sub.add_parser(
        "rebirth-recovery-export",
        help="derive a custody-free runtime-and-ledger recovery snapshot",
    )
    p_recovery_export.add_argument("--snapshot-dir", required=True)
    p_recovery_export.add_argument("--output", required=True)
    p_recovery_export.add_argument("--json", action="store_true", help="emit JSON")

    p_recovery = sub.add_parser(
        "rebirth-recovery-restore",
        help="install a recovery target and restore only canonical ledger events",
    )
    p_recovery.add_argument("--package-dir", required=True)
    p_recovery.add_argument("--snapshot-dir", required=True)
    p_recovery.add_argument("--password-fd", required=True, type=int)
    p_recovery.add_argument("--idempotency-key", required=True)
    p_recovery.add_argument("--json", action="store_true", help="emit JSON")
    seeds = sub.add_parser("seed", help="receive private portable context or prepare a new being")
    seeds.add_argument("--owner", default="clusterctl-cli", help="owner of the private intake")
    commands = seeds.add_subparsers(dest="seed_command", required=True)
    for command in ("create", "upload", "discover", "prepare", "connections", "status", "list", "review", "consent", "ssh", "checks", "witness", "recipient"):
        p = commands.add_parser(command)
        p.add_argument("--json", action="store_true")
        if command not in {"create", "list"}:
            p.add_argument("name")
        if command == "create":
            p.add_argument("--spec", required=True, type=Path)
            p.add_argument("--idempotency-key", required=True)
        if command == "upload":
            p.add_argument("--archive", required=True, type=Path)
            p.add_argument("--sha256", required=True)
        if command in {"prepare", "connections"}:
            p.add_argument("--selection" if command == "prepare" else "--file", type=Path,
                           required=command == "connections")
        if command == "prepare":
            p.add_argument("--defer", action="store_true", help="save the selection for the service worker")
        if command in {"review", "consent"}:
            p.add_argument("--reviews", required=True, type=Path)
            p.add_argument("--worker-uid", default=0, type=int)
        if command == "consent":
            p.add_argument("--file", required=True, type=Path)
        if command in {"ssh", "checks", "witness"}:
            p.add_argument("--progress", required=True, type=Path)
            p.add_argument("--worker-uid", default=0, type=int)
        if command == "recipient":
            p.add_argument("--progress", type=Path)
            p.add_argument("--worker-uid", default=0, type=int)
        if command == "witness":
            p.add_argument("--file", required=True, type=Path)
    return parser


def _rebirth_peers(values: list[str]) -> dict[str, str]:
    peers: dict[str, str] = {}
    for value in values:
        embodiment_id, separator, root = value.partition("=")
        if not separator or not embodiment_id or not root or embodiment_id in peers:
            raise rebirth.RebirthInstallError("rebirth_peer_argument_rejected")
        peers[embodiment_id] = root
    return peers


def _resolve_config(args) -> Config:
    cfg = load_config(args.config)
    if args.state_dir is not None:
        cfg = Config(
            host_id=cfg.host_id,
            incus_project=cfg.incus_project,
            managed_prefix=cfg.managed_prefix,
            profile=cfg.profile,
            state_dir=args.state_dir,
        )
    return cfg


def _adapter_for(cfg: Config):
    return IncusAdapter(
        profile=cfg.profile,
        managed_prefix=cfg.managed_prefix,
        project=cfg.incus_project,
    )


def _render_table(records: list[dict]) -> str:
    headers = [
        "NAME",
        "SPECIES",
        "STATE",
        "IMAGE_VERSION",
        "CPU",
        "MEM_MIB",
        "DISK_GIB",
        "UPTIME_S",
    ]

    def cell(value) -> str:
        return "-" if value is None else str(value)

    rows = [
        [
            rec["name"],
            rec["species"],
            rec["state"],
            cell(rec["image_version"]),
            cell(rec["budgets"].get("cpu")),
            cell(rec["budgets"].get("memory_mib")),
            cell(rec["budgets"].get("disk_gib")),
            cell(rec.get("uptime_s")),
        ]
        for rec in records
    ]
    widths = [
        max(len(headers[i]), *(len(row[i]) for row in rows))
        if rows
        else len(headers[i])
        for i in range(len(headers))
    ]
    lines = ["  ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))]
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)


def _reconcile(cfg: Config) -> list[dict]:
    specs = load_specs(cfg.instances_dir)
    records = reconcile(specs, _adapter_for(cfg), cfg.host_id)
    # Enrich with the last audit event per instance (read-only; the audit
    # log is append-only, reading it is side-effect free).
    for rec in records:
        rec["last_audit_event"] = audit.last_event_for(cfg.state_dir, rec["name"])
    return records


def run(argv=None, adapter=None) -> int:
    """Entry point. ``adapter`` may be injected (tests); None = live IncusAdapter."""
    args = _build_parser().parse_args(argv)
    try:
        cfg = _resolve_config(args)

        if args.command == "seed":
            try:
                seed_result: dict | list
                base = cfg.state_dir
                options = {"owner": args.owner}
                if args.seed_command == "create":
                    seed_result = being_seed.create(base, json.loads(args.spec.read_bytes()),
                                               key=args.idempotency_key, **options)
                elif args.seed_command == "upload":
                    with args.archive.open("rb") as stream:
                        seed_result = being_seed.upload(base, args.name, stream=stream,
                                                   length=args.archive.stat().st_size,
                                                   sha256=args.sha256, **options)
                elif args.seed_command == "prepare":
                    selection = json.loads(args.selection.read_bytes()) if args.selection else None
                    prepare = being_seed.queue_prepare if args.defer else being_seed.prepare
                    seed_result = prepare(base, args.name, selection, **options)
                elif args.seed_command == "connections":
                    seed_result = being_seed.connections(base, args.name, json.loads(args.file.read_bytes()), **options)
                elif args.seed_command == "recipient":
                    from . import onboarding_transfer
                    from .onboarding_local_body import Requests as LocalBodyRequests
                    expected = None
                    if args.progress:
                        expected = LocalBodyRequests(args.progress, worker_uid=args.worker_uid).read(
                            args.name, **options)['expected_being_ref']
                    seed_result = onboarding_transfer.request(base, args.name,
                        expected_being_ref=expected, **options)
                elif args.seed_command == "discover":
                    seed_result = being_seed.discovery(base, args.name, **options)
                elif args.seed_command == "status":
                    seed_result = being_seed.status(base, args.name, **options)
                elif args.seed_command == "ssh":
                    from .onboarding_ingress import Access
                    being_seed.status(base, args.name, **options)
                    try:
                        seed_result = Access(args.progress, worker_uid=args.worker_uid).read(args.name, **options)
                    except FileNotFoundError:
                        seed_result = {"ssh": None}
                elif args.seed_command in {"checks", "witness"}:
                    from .onboarding_acceptance import Requests, read as read_checks, submit as submit_witness
                    being_seed.status(base, args.name, **options)
                    request = Requests(args.progress, worker_uid=args.worker_uid).read(args.name, **options)
                    if args.seed_command == "witness":
                        submit_witness(Path(base), request, json.loads(args.file.read_bytes()))
                    seed_result = read_checks(Path(base), request, progress=args.progress, worker_uid=args.worker_uid)
                elif args.seed_command in {"review", "consent"}:
                    from .onboarding_consent import Reviews, read, submit
                    reviews = Reviews(args.reviews, worker_uid=args.worker_uid)
                    being_seed.status(base, args.name, **options)
                    if args.seed_command == "consent":
                        seed_result = submit(base, args.name, json.loads(args.file.read_bytes()), reviews=reviews, **options)
                    else:
                        proposal = reviews.read(args.name, **options)
                        decision = read(base, proposal, intake_uid=os.geteuid())
                        seed_result = {"review": proposal, "recorded": decision is not None,
                                       "matrix_identity_mode": decision["matrix_identity_mode"] if decision else None}
                else:
                    seed_result = being_seed.list_seeds(base, **options)
                print(json.dumps(seed_result, indent=2))
                return EXIT_OK
            except being_seed.SeedError as error:
                print(json.dumps({"error": str(error)}))
                return {404: EXIT_NOT_FOUND, 409: EXIT_CONFLICT}.get(error.status, 2)
            except (OSError, ValueError, TypeError, KeyError):
                print(json.dumps({"error": "seed_operation_requires_attention"}))
                return EXIT_CONFLICT

        if args.command in (
            "create",
            "start",
            "stop",
            "restart",
            "logs",
            "destroy-plan",
            "snapshot",
            "park",
            "wake",
            "transfer",
            "repair",
        ):
            ad = adapter if adapter is not None else _adapter_for(cfg)
            return lifecycle.dispatch(args, cfg, ad)

        if args.command == "reconcile":
            # Read-only three-source cross-check (issue #19). Exit 0
            # always: discrepancies are data in the findings array.
            from .reconcile import render_human, run_reconcile

            ad = adapter if adapter is not None else _adapter_for(cfg)
            report = run_reconcile(cfg, ad)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(render_human(report))
            return EXIT_OK

        if args.command == "config-show":
            data = {
                "schema": "clusterctl-config/v1",
                "host_id": cfg.host_id,
                "incus_project": cfg.incus_project,
                "managed_prefix": cfg.managed_prefix,
                "profile": cfg.profile,
                "state_dir": cfg.state_dir,
            }
            if args.json:
                print(json.dumps(data, indent=2))
            else:
                print(yaml.safe_dump(data, sort_keys=False), end="")
            return EXIT_OK

        if args.command == "rebirth-install":
            result = rebirth.install_rebirth_package(
                cfg.state_dir,
                args.package_dir,
                _rebirth_peers(args.peer),
                idempotency_key=args.idempotency_key,
                actor=args.actor,
            )
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(
                    f"{result['embodiment_id']} {result['state']} "
                    f"{result['successor_manifest_hash']}"
                )
            return EXIT_OK

        if args.command == "rebirth-rollout-create":
            result = distributed_rebirth.create_rollout_bundle(
                args.package_dir, args.output
            )
            print(
                json.dumps(result, indent=2)
                if args.json
                else f"{result['rollout_id']} {args.output}"
            )
            return EXIT_OK

        if args.command == "rebirth-peer-apply":
            result = distributed_rebirth.apply_peer_rollout(
                cfg.state_dir,
                args.rollout,
                args.embodiment_id,
                actor=args.actor,
                runtime_root=args.runtime_root,
            )
            print(
                json.dumps(result, indent=2)
                if args.json
                else f"{result['embodiment_id']} {result['state']}"
            )
            return EXIT_OK

        if args.command == "rebirth-peer-ack":
            result = distributed_rebirth.acknowledge_peer_rollout(
                cfg.state_dir,
                args.rollout,
                args.embodiment_id,
                actor=args.actor,
                runtime_root=args.runtime_root,
            )
            print(
                rebirth.canonical_bytes(result).decode()  # rebirth-target-admit reads it as is
                if args.json
                else f"{result['embodiment_id']} {result['state']}"
            )
            return EXIT_OK

        if args.command == "rebirth-target-install":
            result = distributed_rebirth.install_distributed_target(
                cfg.state_dir,
                args.package_dir,
                args.rollout,
                idempotency_key=args.idempotency_key,
                actor=args.actor,
            )
            print(
                json.dumps(result, indent=2)
                if args.json
                else f"{result['embodiment_id']} {result['state']} admission-required"
            )
            return EXIT_OK

        if args.command == "rebirth-target-admit":
            result = distributed_rebirth.record_target_admission(
                cfg.state_dir, args.rollout, args.ack, unconfirmed=args.unconfirmed
            )
            print(
                json.dumps(result, indent=2)
                if args.json
                else f"{result['admission_id']} admitted"
            )
            if not result["acknowledgements"]:
                print(
                    "awaiting-distribution: no active participant has confirmed this enrollment;"
                    " apply the rollout on the first that returns",
                    file=sys.stderr,
                )
            return EXIT_OK

        if args.command == "rebirth-target-confirmations":
            result = distributed_rebirth.target_confirmations(
                cfg.state_dir, args.embodiment_id
            )
            if args.rollout_output:
                distributed_rebirth.admitted_rollout(
                    cfg.state_dir, result["rollout_id"], args.rollout_output
                )
            lines = [
                f"{row['embodiment_id']} {row['state']}"
                for row in result["participants"]
            ]
            if result["awaiting_distribution"]:
                lines.append(
                    "awaiting-distribution: no active participant has confirmed this enrollment;"
                    " apply the rollout on the first one that returns"
                )
            print(json.dumps(result, indent=2) if args.json else "\n".join(lines))
            return EXIT_OK

        if args.command == "rebirth-recovery-export":
            result = recovery_rebirth.export_recovery_snapshot(
                args.snapshot_dir, args.output
            )
            print(
                json.dumps(result, indent=2)
                if args.json
                else (
                    f"{result['recovery_snapshot_sha256']} {args.output} custody-free"
                )
            )
            return EXIT_OK

        if args.command == "rebirth-recovery-restore":
            used = False

            def read_password() -> bytearray:
                nonlocal used
                if used or args.password_fd < 0:
                    raise recovery_rebirth.RecoveryRebirthError(
                        "recovery_rebirth_password_rejected"
                    )
                used = True
                try:
                    value = os.read(args.password_fd, 4097)
                finally:
                    os.close(args.password_fd)
                if not 12 <= len(value) <= 4096:
                    raise recovery_rebirth.RecoveryRebirthError(
                        "recovery_rebirth_password_rejected"
                    )
                return bytearray(value)

            try:
                result = recovery_rebirth.install_recovery_rebirth(
                    cfg.state_dir,
                    args.package_dir,
                    args.snapshot_dir,
                    read_password,
                    idempotency_key=args.idempotency_key,
                    actor=args.actor,
                )
            finally:
                if not used:
                    os.close(args.password_fd)
            print(
                json.dumps(result, indent=2)
                if args.json
                else f"{result['embodiment_id']} {result['state']}"
            )
            return EXIT_OK

        if adapter is not None:
            specs = load_specs(cfg.instances_dir)
            records = reconcile(specs, adapter, cfg.host_id)
            for record in records:
                record["last_audit_event"] = audit.last_event_for(
                    cfg.state_dir, record["name"]
                )
        else:
            records = _reconcile(cfg)

        if args.command == "list":
            if args.json:
                print(json.dumps(records, indent=2))
            else:
                print(_render_table(records))
            return EXIT_OK

        # status <name>
        rec = find_record(records, args.name)
        if rec is None:
            print(f"clusterctl: instance {args.name!r} not found", file=sys.stderr)
            return EXIT_NOT_FOUND
        if args.json:
            print(json.dumps(rec, indent=2))
        else:
            print(_render_table([rec]))
            for entry in rec.get("drift") or []:
                print(
                    f"drift: {entry['field']}: declared={entry['declared']} actual={entry['actual']}"
                )
        return EXIT_OK

    except (
        ConfigError,
        SpecError,
        IncusError,
        rebirth.RebirthInstallError,
        distributed_rebirth.DistributedRebirthError,
        recovery_rebirth.RecoveryRebirthError,
    ) as exc:
        print(f"clusterctl: error: {exc}", file=sys.stderr)
        return EXIT_INTERNAL
    except Exception as exc:  # noqa: BLE001  # pragma: no cover - defensive
        print(f"clusterctl: internal error: {exc!r}", file=sys.stderr)
        return EXIT_INTERNAL


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
