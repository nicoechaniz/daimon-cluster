"""Foreground supervisor for an installed root-authorized fresh embodiment."""

from __future__ import annotations

import argparse
import json
import os
import selectors
import signal
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from . import audit
from .admission import (
    DEFAULT_LEASE_TTL_S,
    AdmissionClient,
    AdmissionEndpoint,
    AdmissionError,
)
from .admission_supervisor import _SUPERVISORS, _SUPERVISORS_LOCK
from .admission_supervisor import AdmissionSupervisor as _AdmissionSupervisor
from .embodiments import Registry, RegistryError
from .locks import acquire
from .matrix_host import MATRIX_CONTRACT_COMMIT, _matrix_api, matrix_client, matrix_root
from .operation_journal import OperationJournal
from .rebirth import RebirthInstallError, _owner_directory, _read_json

RESULT_SCHEMA = "dm.cluster.rebirth-host-result/v1"
ADMISSION_CLIENT_SCHEMA = "dm.cluster.admission-client/v1"


class RebirthHostError(RuntimeError):
    """Stable refusal at the fresh-embodiment process boundary."""


def _own_rows(manifest: Mapping[str, Any], embodiment_id: str) -> list[Any]:
    return [row for row in manifest["embodiments"] if row.get("embodiment_id") == embodiment_id]


def _verified_start_predecessors(
    history: list[dict[str, Any]], manifest: Mapping[str, Any], embodiment_id: str
) -> frozenset[str]:
    # The caller already verified the full linked Matrix authority history. A
    # sibling's restart, recovery or credential change leaves this body's own
    # rows as installed, so it does not end the chain either.
    predecessors = set()
    following = manifest
    for epoch in reversed(history):
        successor = epoch["successor"]
        if successor["schema"] not in {
            "dm.we.embodiment-enrollment/v1",
            "dm.we.embodiment-retirement/v1",
        } and _own_rows(epoch["manifest"], embodiment_id) != _own_rows(following, embodiment_id):
            break
        following = epoch["manifest"]
        predecessors.add(successor["previous_manifest_hash"])
    return frozenset(predecessors)


def _installed_identity(state: Path, embodiment_id: str) -> dict[str, Any]:
    root = _owner_directory(matrix_root(state, embodiment_id))
    bundle = _read_json(root / "runtime.json")
    try:
        authority = _matrix_api()["operator_rebirth"].authority_from_runtime_bundle(
            bundle
        )
        origin = bundle["local_origin"]
    except Exception as exception:
        raise RebirthHostError("rebirth_host_runtime_rejected") from exception
    if not isinstance(origin, dict) or origin.get("embodiment_id") != embodiment_id:
        raise RebirthHostError("rebirth_host_runtime_rejected")
    journal = OperationJournal(state)
    install = journal.latest_completed_for_result(
        "rebirth-install", "embodiment_id", embodiment_id
    )
    result = None if install is None else install.get("result")
    if not isinstance(result, dict):
        raise RebirthHostError("rebirth_host_install_receipt_missing")
    activation_id = result.get("activation_id")
    if not isinstance(activation_id, str):
        raise RebirthHostError("rebirth_host_install_receipt_missing")
    install_target = f"rebirth:{authority.manifest.being_ref}:{activation_id}"
    installed_manifest = result.get("successor_manifest_hash")
    predecessors = _verified_start_predecessors(
        bundle["authority_history"], bundle["manifest"], embodiment_id
    )
    if (
        install is None
        or install["target"] != install_target
        or install["operation"] != "rebirth-install"
        or install["state"] != "completed"
        or result.get("embodiment_id") != embodiment_id
        or result.get("incarnation_id") != origin.get("incarnation_id")
        or not isinstance(installed_manifest, str)
        or (installed_manifest != authority.manifest.digest and installed_manifest not in predecessors)
    ):
        raise RebirthHostError("rebirth_host_install_receipt_missing")
    rollout_id = result.get("rollout_id")
    participants = result.get("participant_embodiment_ids")
    admission_required = result.get("admission_required")
    rollout_gate: dict[str, Any] | None = None
    if any(
        value is not None for value in (rollout_id, participants, admission_required)
    ):
        if (
            not isinstance(rollout_id, str)
            or not isinstance(participants, list)
            or not participants
            or participants != sorted(participants)
            or len(participants) != len(set(participants))
            or not all(isinstance(item, str) and item for item in participants)
            or admission_required is not True
        ):
            raise RebirthHostError("rebirth_host_install_receipt_missing")
        rollout_gate = {
            "rollout_id": rollout_id,
            "participant_embodiment_ids": participants,
            "manifest_hash": installed_manifest,
        }
    history = bundle.get("authority_history")
    last_successor = (
        history[-1].get("successor")
        if isinstance(history, list) and history and isinstance(history[-1], dict)
        else None
    )
    recovery_gate = bool(
        isinstance(last_successor, dict)
        and last_successor.get("schema") == "dm.we.recovery-rebirth/v1"
    )
    try:
        member = next(
            row
            for row in authority.manifest.value["embodiments"]
            if row.get("embodiment_id") == embodiment_id
        )
        if member.get("status") != "active":
            raise RebirthHostError("rebirth_host_runtime_rejected")
        credential_id = member["embodiment_credential_id"]
    except (KeyError, StopIteration, TypeError) as exception:
        raise RebirthHostError("rebirth_host_runtime_rejected") from exception
    if not isinstance(credential_id, str) or not credential_id:
        raise RebirthHostError("rebirth_host_runtime_rejected")
    return {
        "activation_id": activation_id,
        "being_ref": authority.manifest.being_ref,
        "manifest_hash": authority.manifest.digest,
        "installed_manifest_hash": installed_manifest,
        "verified_predecessor_manifests": predecessors,
        "credential_id": credential_id,
        "origin": dict(origin),
        "rollout_gate": rollout_gate,
        "recovery_gate": recovery_gate,
    }


def _response(call: Any, code: str) -> dict[str, Any]:
    try:
        response = call()[1]
    except Exception as exception:
        raise RebirthHostError(code) from exception
    if response.get("ok") is not True or not isinstance(response.get("result"), dict):
        raise RebirthHostError(code)
    return response["result"]


def _verify_ready(state: Path, identity: Mapping[str, Any]) -> dict[str, Any]:
    origin = identity["origin"]
    embodiment_id = origin["embodiment_id"]
    try:
        client = matrix_client(state, embodiment_id)
    except Exception as exception:
        raise RebirthHostError("rebirth_host_client_rejected") from exception
    status = _response(client.runtime_status, "rebirth_host_status_rejected")
    me = _response(client.scope_me, "rebirth_host_me_rejected")
    we = _response(client.scope_we, "rebirth_host_we_rejected")
    active_ids = {
        row.get("embodiment_id")
        for row in we.get("embodiments", [])
        if isinstance(row, dict) and row.get("manifest_status") == "active"
    }
    if (
        status.get("integrity") != "ok"
        or status.get("being_ref") != identity["being_ref"]
        or status.get("manifest_hash") != identity["manifest_hash"]
        or status.get("local_origin") != origin
        or me.get("origin") != origin
        or me.get("body", {}).get("state") != "running"
        or embodiment_id not in active_ids
    ):
        raise RebirthHostError("rebirth_host_readiness_mismatch")
    return {
        "integrity": "ok",
        "active_embodiment_ids": sorted(active_ids),
    }


def _wait_ready(
    descriptor: int, process: subprocess.Popen[bytes], timeout_s: float
) -> None:
    selector = selectors.DefaultSelector()
    try:
        selector.register(descriptor, selectors.EVENT_READ)
        events = selector.select(timeout_s)
        ready = os.read(descriptor, 64) if events else b""
    finally:
        selector.close()
        os.close(descriptor)
    if ready != b"READY\n":
        if events and not ready:
            # EOF can arrive just before the process exit becomes observable.
            # Give it a chance to flush its bounded startup diagnostic.
            try:
                process.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                pass
        if process.poll() is None:
            process.terminate()
        try:
            _stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            _stdout, stderr = process.communicate(timeout=10)
        diagnostic = "rebirth_host_startup_refused"
        if 1 <= len(stderr) <= 4096:
            try:
                value = json.loads(stderr)
                code = value.get("code") if isinstance(value, dict) else None
                if isinstance(code, str) and code.replace("_", "").isalnum():
                    diagnostic = f"rebirth_host_startup_diagnostic:{code}"
            except (UnicodeDecodeError, json.JSONDecodeError):
                diagnostic = "rebirth_host_startup_diagnostic"
        raise RebirthHostError(diagnostic)


def _terminate(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
    try:
        process.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate(timeout=10)


def _supervisor_for(
    process: subprocess.Popen[bytes],
) -> _AdmissionSupervisor | None:
    with _SUPERVISORS_LOCK:
        supervisor = _SUPERVISORS.get(process.pid)
        if supervisor is not None and supervisor.process is not process:
            raise RebirthHostError("rebirth_host_shutdown_process_mismatch")
        return supervisor


def request_rebirth_host_shutdown(process: subprocess.Popen[bytes]) -> None:
    """Request an admission-coordinated graceful runtime shutdown."""

    if process.poll() is not None:
        return
    supervisor = _supervisor_for(process)
    if supervisor is None:
        process.terminate()
        return
    supervisor.request_shutdown()


def stop_rebirth_host(
    process: subprocess.Popen[bytes], *, timeout_s: float = 10.0
) -> tuple[bytes, bytes]:
    """Stop a runtime, drain its pipes and finish its admission release."""

    if timeout_s <= 0 or timeout_s > 300:
        raise RebirthHostError("rebirth_host_shutdown_argument_rejected")
    supervisor = _supervisor_for(process)
    request_rebirth_host_shutdown(process)
    try:
        stdout, stderr = process.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        if supervisor is not None:
            supervisor.force_stop("graceful-shutdown-timeout")
        elif process.poll() is None:
            process.kill()
        stdout, stderr = process.communicate(timeout=timeout_s)
    wait_rebirth_host_shutdown(process, timeout_s=timeout_s)
    return stdout, stderr


def wait_rebirth_host_shutdown(
    process: subprocess.Popen[bytes], *, timeout_s: float = 10.0
) -> None:
    """Wait until admission supervision has finished after a runtime exits.

    Waiting only for the child process is not enough: the supervisor publishes
    the final release after observing that exit.  Callers that immediately
    restart an embodiment or remove its state need an explicit lifecycle
    boundary instead of racing that bounded final authority exchange.
    """

    if timeout_s <= 0 or timeout_s > 300:
        raise RebirthHostError("rebirth_host_shutdown_argument_rejected")
    if process.poll() is None:
        raise RebirthHostError("rebirth_host_shutdown_runtime_running")
    supervisor = _supervisor_for(process)
    deadline = time.monotonic() + timeout_s
    if supervisor is not None:
        if not supervisor._finished.wait(timeout_s):
            raise RebirthHostError("rebirth_host_shutdown_timeout")
        supervisor.thread.join()
    observer = getattr(process, '_matrix_body_observer', None)
    if observer is not None:
        observer.thread.join(max(0, deadline - time.monotonic()))
        if observer.thread.is_alive():
            raise RebirthHostError('rebirth_host_shutdown_timeout')


def _owner_file(path: Path) -> Path:
    try:
        info = path.lstat()
    except OSError as exception:
        raise RebirthHostError("rebirth_host_admission_config_missing") from exception
    if (
        info.st_uid != os.geteuid()
        or not stat.S_ISREG(info.st_mode)
        or info.st_mode & 0o077
    ):
        raise RebirthHostError("rebirth_host_admission_config_rejected")
    return path


def _configured_admission_client(
    state: Path, identity: Mapping[str, Any], *, config_path: Path | None = None
) -> AdmissionClient:
    try:
        path = config_path if config_path is not None else state / "admission-client.json"
        config = _read_json(_owner_file(path))
    except RebirthHostError:
        raise
    except RebirthInstallError as exception:
        raise RebirthHostError(
            "rebirth_host_admission_config_rejected"
        ) from exception
    required = {
        "schema",
        "endpoint",
        "holder_key_path",
        "holder_key_id",
        "authority_key_id",
        "authority_public_key",
        "lease_ttl_s",
    }
    if not isinstance(config, dict) or set(config) != required:
        raise RebirthHostError("rebirth_host_admission_config_rejected")
    if config.get("schema") != ADMISSION_CLIENT_SCHEMA:
        raise RebirthHostError("rebirth_host_admission_config_rejected")
    if not all(
        isinstance(config.get(field), str) and config[field]
        for field in (
            "holder_key_path",
            "holder_key_id",
            "authority_key_id",
            "authority_public_key",
        )
    ):
        raise RebirthHostError("rebirth_host_admission_config_rejected")
    endpoint_config = config.get("endpoint")
    if not isinstance(endpoint_config, dict):
        raise RebirthHostError("rebirth_host_admission_config_rejected")
    try:
        if set(endpoint_config) == {"transport", "path"} and endpoint_config.get(
            "transport"
        ) == "unix-local-fixture":
            endpoint = AdmissionEndpoint.local_fixture(endpoint_config["path"])
        elif set(endpoint_config) == {"transport", "host", "port"} and endpoint_config.get(
            "transport"
        ) == "tcp-authenticated":
            endpoint = AdmissionEndpoint.network(
                endpoint_config["host"], endpoint_config["port"]
            )
        else:
            raise AdmissionError("unsupported admission endpoint")
    except (AdmissionError, KeyError, TypeError):
        raise RebirthHostError("rebirth_host_admission_config_rejected") from None
    lease_ttl_s = config["lease_ttl_s"]
    if (
        isinstance(lease_ttl_s, bool)
        or not isinstance(lease_ttl_s, int)
        or not 3 <= lease_ttl_s <= 300
    ):
        raise RebirthHostError("rebirth_host_admission_config_rejected")
    try:
        from .fences import Ed25519Signer

        signer = Ed25519Signer(config["holder_key_path"], config["holder_key_id"])
        return AdmissionClient(
            endpoint,
            holder_signer=signer,
            authority_key_id=config["authority_key_id"],
            authority_public_key=config["authority_public_key"],
            being_ref=identity["being_ref"],
            body_ref=identity["origin"]["body_ref"],
            embodiment_id=identity["origin"]["embodiment_id"],
            incarnation_id=identity["origin"]["incarnation_id"],
            activation_id=identity["activation_id"],
            credential_id=identity["credential_id"],
            manifest_hash=identity["installed_manifest_hash"],
            lease_ttl_s=lease_ttl_s,
        )
    except (AdmissionError, KeyError) as exception:
        raise RebirthHostError("rebirth_host_admission_config_rejected") from exception


def _provision_distributed_visibility(
    state: Path, embodiment_id: str, password_descriptor: int, timeout_s: float
) -> int:
    """Provision a stopped receiver and retain its unlock only in an anonymous fd."""
    from .matrix_host import _password_reader

    password = _password_reader(password_descriptor)()
    replay = -1
    try:
        replay = os.memfd_create("matrix-visibility-unlock", os.MFD_CLOEXEC)
        if os.write(replay, password) != len(password):
            raise RebirthHostError("rebirth_host_visibility_provision_refused")
        os.lseek(replay, 0, os.SEEK_SET)
        subprocess.run(
            [
                sys.executable, "-B", "-m", "clusterctl.matrix_host",
                "--state-dir", str(state), "--embodiment-id", embodiment_id,
                "--password-fd", str(replay), "--provision-visibility",
            ],
            pass_fds=(replay,),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s,
            check=True,
        )
        os.lseek(replay, 0, os.SEEK_SET)
        return replay
    except BaseException:
        if replay >= 0:
            os.close(replay)
        raise
    finally:
        password[:] = bytes(len(password))


def launch_rebirth_host(
    state_dir: str | Path,
    embodiment_id: str,
    password_descriptor: int,
    *,
    actor: str = "clusterctl-rebirth-host",
    timeout_s: float = 30.0,
    production_fence_verifier: bool = False,
    admission_body_observer: bool = False,
    admission_client: AdmissionClient | None = None,
    admission_client_config: Path | None = None,
    admission_lease_ttl_s: int = DEFAULT_LEASE_TTL_S,
    visibility_installation: Path | None = None,
    tribe_root: Path | None = None,
    native_source_profile: Path | None = None,
    recover_native_start: str | None = None,
) -> tuple[subprocess.Popen[bytes], dict[str, Any]]:
    """Admit, start and authenticate one installed fresh embodiment."""

    if (
        password_descriptor < 0
        or timeout_s <= 0
        or timeout_s > 300
        or (admission_client is not None and admission_client_config is not None)
        or isinstance(admission_lease_ttl_s, bool)
        or not 3 <= admission_lease_ttl_s <= 300
    ):
        raise RebirthHostError("rebirth_host_argument_rejected")
    state = _owner_directory(Path(state_dir), create=True)
    identity = _installed_identity(state, embodiment_id)
    native_selection = None
    if admission_body_observer and (production_fence_verifier or native_source_profile is not None):
        os.close(password_descriptor)
        raise RebirthHostError("rebirth_host_body_observer_options_conflict")
    if native_source_profile is not None:
        if production_fence_verifier or visibility_installation is not None or tribe_root is not None:
            os.close(password_descriptor)
            raise RebirthHostError("rebirth_host_native_options_conflict")
        from . import rebirth_native
        try:
            native_selection = rebirth_native.prepare(state, identity, native_source_profile, password_descriptor)
        except BaseException:
            os.close(password_descriptor)
            raise
    if tribe_root is not None:
        from .matrix_host import _public_bundle, _standalone_tribe_authorities

        try:
            root = matrix_root(state, embodiment_id)
            tribe_root, _ = _standalone_tribe_authorities(root, tribe_root, _public_bundle(root, "runtime.json"))
        except Exception as exception:
            os.close(password_descriptor)
            raise RebirthHostError("rebirth_host_tribe_preflight_refused") from exception
    origin = identity["origin"]
    rollout_gate = identity["rollout_gate"]
    if rollout_gate is not None:
        try:
            from .distributed_rebirth import require_target_admission

            require_target_admission(
                state,
                rollout_gate["rollout_id"],
                rollout_gate["participant_embodiment_ids"],
                rollout_gate["manifest_hash"],
            )
        except Exception as exception:
            os.close(password_descriptor)
            raise RebirthHostError(
                "rebirth_host_rollout_admission_missing"
            ) from exception
    if identity["recovery_gate"]:
        recovery = OperationJournal(state).latest_completed_for_result(
            "rebirth-recovery-restore", "activation_id", identity["activation_id"]
        )
        recovery_result = None if recovery is None else recovery.get("result")
        if (
            not isinstance(recovery_result, dict)
            or recovery_result.get("embodiment_id") != embodiment_id
            or recovery_result.get("successor_manifest_hash")
            != identity["manifest_hash"]
            or recovery_result.get("state") != "installed-restored-stopped"
            or recovery_result.get("custody_free_transfer") is not True
        ):
            os.close(password_descriptor)
            raise RebirthHostError("rebirth_host_recovery_restore_missing")
    try:
        client = admission_client or _configured_admission_client(
            state, identity, config_path=admission_client_config
        )
        if admission_client is None:
            admission_lease_ttl_s = client.lease_ttl_s
        if any(
            getattr(client, field) != expected
            for field, expected in (
                ("being_ref", identity["being_ref"]),
                ("body_ref", origin["body_ref"]),
                ("embodiment_id", embodiment_id),
                ("incarnation_id", origin["incarnation_id"]),
                ("activation_id", identity["activation_id"]),
                ("credential_id", identity["credential_id"]),
                ("manifest_hash", identity["installed_manifest_hash"]),
            )
        ):
            raise AdmissionError("admission client identity mismatch")
    except RebirthHostError:
        os.close(password_descriptor)
        raise
    except AdmissionError as exception:
        os.close(password_descriptor)
        raise RebirthHostError("rebirth_host_admission_refused") from exception
    journal = OperationJournal(state)
    target = f"rebirth-start:{embodiment_id}:{identity['activation_id']}"
    try:
        with acquire(state, embodiment_id, "rebirth-start", ends_with_process=True):
            intent = {
                "schema": "dm.cluster.rebirth-host-intent/v1",
                "activation_id": identity["activation_id"],
                "origin": origin,
                "successor_manifest_hash": identity["manifest_hash"],
                "runtime_call": {
                    "operation": "matrix-host",
                    "matrix_contract_commit": MATRIX_CONTRACT_COMMIT,
                },
            }
            if native_selection is not None:
                intent["runtime_call"] = {"operation":"native-source", "selection":native_selection}
            from . import rebirth_native

            record = rebirth_native.start_record(
                journal, target, intent, actor=actor, embodiment_id=embodiment_id,
                recover_operation_id=recover_native_start,
                authority_predecessors=identity["verified_predecessor_manifests"])
            if record["state"] == "planned":
                record = journal.advance(record["operation_id"], "runtime-dispatching")
            registry = Registry(state)
            registered = registry.status(embodiment_id)
            if (
                rollout_gate is not None
                and registered["status"] == "stopped"
                and registered["current_incarnation_id"] is None
                and native_selection is None
                and visibility_installation is None
                and tribe_root is None
            ):
                try:
                    provision_descriptor, password_descriptor = password_descriptor, -1
                    password_descriptor = _provision_distributed_visibility(
                        state, embodiment_id, provision_descriptor, timeout_s
                    )
                except (OSError, RuntimeError, subprocess.SubprocessError) as exception:
                    raise RebirthHostError("rebirth_host_visibility_provision_refused") from exception
            # Acquire only after the local operation lock and durable intent,
            # but before registry or process effects.
            try:
                lease_started_monotonic = time.monotonic()
                admission_receipt = client.acquire(ttl_s=admission_lease_ttl_s)
            except AdmissionError as exception:
                raise RebirthHostError("rebirth_host_admission_refused") from exception
            conservative_deadline = (
                lease_started_monotonic + admission_lease_ttl_s
            )

            def require_current_admission(
                code: str, *, minimum_remaining_s: float
            ) -> dict[str, Any]:
                try:
                    current = client.current()
                except AdmissionError as exception:
                    raise RebirthHostError(code) from exception
                if (
                    current is None
                    or current.get("session_id") != client.session_id
                    or current.get("proof_ref")
                    != admission_receipt.get("proof_ref")
                    or conservative_deadline - time.monotonic()
                    <= minimum_remaining_s
                ):
                    raise RebirthHostError(code)
                return current

            require_current_admission(
                "rebirth_host_admission_lost_before_effect",
                minimum_remaining_s=admission_lease_ttl_s / 2,
            )
            registry_started_here = False
            operation_id = record["operation_id"]

            def compensate_registry_start(code: str) -> None:
                nonlocal record, registry_started_here
                if not registry_started_here:
                    return
                try:
                    registry.rollback_start(
                        embodiment_id,
                        incarnation_id=origin["incarnation_id"],
                    )
                    record = journal.advance(
                        operation_id,
                        "runtime-dispatching",
                        runtime_observation={
                            "registry_start_compensated": True,
                            "embodiment_id": embodiment_id,
                            "incarnation_id": origin["incarnation_id"],
                            "reason": code,
                        },
                        last_error=code,
                    )
                    registry_started_here = False
                except Exception as exception:
                    journal.advance(
                        operation_id,
                        "degraded",
                        last_error="rebirth_host_registry_compensation_failed",
                    )
                    raise RebirthHostError(
                        "rebirth_host_registry_compensation_failed"
                    ) from exception

            try:
                registered = registry.status(embodiment_id)
                if (
                    registered["status"] == "stopped"
                    and registered["current_incarnation_id"] is None
                ):
                    require_current_admission(
                        "rebirth_host_admission_lost_before_registry",
                        minimum_remaining_s=admission_lease_ttl_s / 2,
                    )
                    registry.start(
                        embodiment_id,
                        incarnation_id=origin["incarnation_id"],
                        started_at_ms=int(time.time_ns() // 1_000_000),
                    )
                    registry_started_here = True
                    try:
                        require_current_admission(
                            "rebirth_host_admission_lost_after_registry",
                            minimum_remaining_s=admission_lease_ttl_s / 3,
                        )
                    except RebirthHostError:
                        compensate_registry_start(
                            "rebirth_host_admission_lost_after_registry"
                        )
                        raise
                    registered = registry.status(embodiment_id)
            except RegistryError as exception:
                compensate_registry_start("rebirth_host_registry_rejected")
                raise RebirthHostError("rebirth_host_registry_rejected") from exception
            if (
                registered.get("body_ref") != origin["body_ref"]
                or registered.get("status") != "running"
                or registered.get("current_incarnation_id")
                != origin["incarnation_id"]
            ):
                compensate_registry_start("rebirth_host_registry_rejected")
                raise RebirthHostError("rebirth_host_registry_rejected")

            # The shared lease is acquired inside the local operation lock,
            # after all recovery/journal checks.  Its signed current position is
            # re-read at the last boundary before the runtime effect.
            try:
                require_current_admission(
                    "rebirth_host_admission_lost_before_spawn",
                    minimum_remaining_s=admission_lease_ttl_s / 3,
                )
            except RebirthHostError:
                compensate_registry_start("rebirth_host_admission_lost_before_spawn")
                raise RebirthHostError("rebirth_host_admission_lost_before_spawn")
            ready_read, ready_write = os.pipe()
            command = [
                sys.executable,
                "-m",
                "clusterctl.matrix_host",
                "--state-dir",
                str(state),
                "--embodiment-id",
                embodiment_id,
                "--password-fd",
                str(password_descriptor),
                "--ready-fd",
                str(ready_write),
                "--guardian-pid",
                str(os.getpid()),
            ]
            if production_fence_verifier:
                command.append("--production-fence-verifier")
            if visibility_installation is not None:
                command.extend(["--visibility-installation", str(visibility_installation)])
            if tribe_root is not None:
                command.extend(["--tribe-root", str(tribe_root)])
            body_parent: socket.socket | None = None
            body_child: socket.socket | None = None
            descriptors: tuple[int, ...] = (ready_write,)
            if native_selection is not None or admission_body_observer:
                body_parent, body_child = socket.socketpair()
                descriptors += (body_child.fileno(),)
            if native_selection is None:
                descriptors += (password_descriptor,)
                if body_child is not None:
                    command.extend(["--body-observer-fd", str(body_child.fileno())])
            else:
                assert body_parent is not None and body_child is not None
                try:
                    command = rebirth_native.command(native_selection, ready_write,
                        body_observer_fd=body_child.fileno())
                except BaseException:
                    body_parent.close()
                    body_child.close()
                    os.close(ready_read)
                    os.close(ready_write)
                    compensate_registry_start('rebirth_host_spawn_failed')
                    raise
            process: subprocess.Popen[bytes] | None = None
            try:
                process = subprocess.Popen(
                    command,
                    pass_fds=descriptors,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            except BaseException:
                os.close(ready_read)
                if body_parent is not None:
                    body_parent.close()
                compensate_registry_start("rebirth_host_spawn_failed")
                raise
            finally:
                os.close(password_descriptor)
                os.close(ready_write)
                if body_child is not None:
                    body_child.close()
            assert process is not None
            supervisor = _AdmissionSupervisor(
                process,
                client,
                admission_receipt,
                admission_lease_ttl_s,
                lease_started_monotonic=lease_started_monotonic,
            )
            supervisor.start()
            try:
                if body_parent is not None:
                    from . import rebirth_native

                    observer = rebirth_native.NativeBodyObserver(state, origin, body_parent, process, supervisor)
                    setattr(process, '_matrix_body_observer', observer)
                    observer.thread.start()
                _wait_ready(ready_read, process, timeout_s)
                ready_admission = supervisor.verify_current(
                    minimum_remaining_s=admission_lease_ttl_s / 4
                )
                if ready_admission is None:
                    raise RebirthHostError("rebirth_host_admission_lost_at_ready")
                observation = (_verify_ready(state, identity) if native_selection is None else
                    rebirth_native.verify_ready(state, identity, process.pid, native_selection))
                if record["state"] == "runtime-dispatching":
                    record = journal.advance(
                        record["operation_id"],
                        "runtime-applied",
                        runtime_observation=observation,
                    )
                if record["state"] == "runtime-applied":
                    record = journal.advance(
                        record["operation_id"],
                        "logical-committed",
                        logical_observation={
                            "embodiment_id": embodiment_id,
                            "incarnation_id": origin["incarnation_id"],
                            "status": "running",
                        },
                    )
                result = {
                    "schema": RESULT_SCHEMA,
                    "activation_id": identity["activation_id"],
                    "being_ref": identity["being_ref"],
                    "embodiment_id": embodiment_id,
                    "incarnation_id": origin["incarnation_id"],
                    "successor_manifest_hash": identity["manifest_hash"],
                    "integrity": observation["integrity"],
                    "active_embodiment_ids": observation["active_embodiment_ids"],
                    "state": "running-ready",
                }
                if record["state"] == "logical-committed":
                    audit.append_event(
                        state,
                        actor=actor,
                        action="rebirth-start",
                        target=embodiment_id,
                        result="ok",
                        detail={
                            "activation_id": identity["activation_id"],
                            "successor_manifest_hash": identity["manifest_hash"],
                        },
                        idempotency_key=(
                            f"rebirth-start:{identity['activation_id']}:native:{record['operation_id']}"
                            if ('native_start_predecessor' in record['intent']
                                or 'native_start_recovery' in record['intent']) else
                            f"rebirth-start:{identity['activation_id']}"),
                        event_id=record["audit_event_id"],
                    )
                    record = journal.advance(record["operation_id"], "audited")
                if record["state"] == "audited":
                    record = journal.advance(
                        record["operation_id"], "completed", result=result
                    )
                if record["state"] != "completed" or record["result"] != result:
                    raise RebirthHostError("rebirth_host_result_conflict")
                return process, {**result, "admission": supervisor.receipt}
            except BaseException:
                _terminate(process)
                if body_parent is not None:
                    body_parent.close()
                # Do not return an error while the non-daemon admission
                # supervisor still owns a final release exchange or the
                # child's pipe descriptors.  This also keeps failed startup
                # from contaminating the next launch in the same process.
                wait_rebirth_host_shutdown(process)
                raise
    except BaseException:
        try:
            os.close(password_descriptor)
        except OSError:
            pass
        try:
            client.release()
        except AdmissionError:
            pass
        raise


def _diagnostic(code: str) -> None:
    print(
        json.dumps(
            {"schema": "dm.cluster.rebirth-host-diagnostic/v1", "code": code},
            sort_keys=True,
            separators=(",", ":"),
        ),
        file=sys.stderr,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--embodiment-id", required=True)
    parser.add_argument("--password-fd", type=int, required=True)
    parser.add_argument("--ready-fd", type=int)
    parser.add_argument("--production-fence-verifier", action="store_true")
    parser.add_argument("--admission-body-observer", action="store_true")
    parser.add_argument("--native-source-profile", type=Path)
    parser.add_argument("--admission-client-config", type=Path)
    parser.add_argument("--visibility-installation", type=Path)
    parser.add_argument("--tribe-root", type=Path)
    parser.add_argument("--recover-native-start")
    args = parser.parse_args(argv)
    try:
        process, result = launch_rebirth_host(
            args.state_dir,
            args.embodiment_id,
            args.password_fd,
            production_fence_verifier=args.production_fence_verifier,
            admission_body_observer=args.admission_body_observer,
            native_source_profile=args.native_source_profile,
            admission_client_config=args.admission_client_config,
            visibility_installation=args.visibility_installation,
            tribe_root=args.tribe_root,
            recover_native_start=args.recover_native_start,
        )
        if args.ready_fd is not None:
            os.write(args.ready_fd, b"READY\n")
            os.close(args.ready_fd)

        def stop(_number: int, _frame: object) -> None:
            request_rebirth_host_shutdown(process)

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        return_code = process.wait()
        wait_rebirth_host_shutdown(process)
        if return_code != 0:
            raise RebirthHostError("rebirth_host_process_failed")
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    except RebirthHostError as exception:
        _diagnostic(str(exception))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "RESULT_SCHEMA",
    "RebirthHostError",
    "launch_rebirth_host",
    "main",
    "request_rebirth_host_shutdown",
    "stop_rebirth_host",
    "wait_rebirth_host_shutdown",
]
