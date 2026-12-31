from __future__ import annotations

import atexit
import hashlib
import json
import multiprocessing
import os
import signal
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, closing
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from daimon_matrix.client import ClientConfig, LocalClient
from daimon_matrix.operator_bootstrap import PROFILE_SCHEMA, _create
from daimon_matrix.operator_rebirth import (
    activate_target_runtime,
    authority_from_document,
    authorize_from_root_custody,
    create_target_preparation,
)
from daimon_matrix.runtime import load_runtime
from daimon_matrix.daemon import acquire_lock
from daimon_matrix.native_egress import closed_visibility, VISIBILITY_SCHEMA_VERSION

from clusterctl import audit, cli, distributed_rebirth, rebirth, rebirth_host, matrix_host
from clusterctl.admission import (
    AdmissionAuthority,
    AdmissionClient,
    AdmissionServer,
    serve_in_thread,
)
from clusterctl.embodiments import Registry
from clusterctl.fences import Ed25519Signer, ResourceFenceStore
from clusterctl.matrix_host import (
    MatrixHostError,
    create_portable_snapshot,
    matrix_client_root,
    matrix_curator_client_root,
    matrix_root,
)
from clusterctl.operation_journal import OperationJournal, canonical_bytes
from clusterctl.production_fences import create_holder_enrollment


class SimulatedCrash(BaseException):
    pass


_DISPOSABLE_ADMISSION_SERVERS: list[tuple[AdmissionServer, threading.Thread]] = []
_REAL_RUNTIME_LEASE_TTL_S = 10


def _close_disposable_admission_servers() -> None:
    for server, thread in _DISPOSABLE_ADMISSION_SERVERS:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    _DISPOSABLE_ADMISSION_SERVERS.clear()


atexit.register(_close_disposable_admission_servers)


def _ensure_production_fences(
    state: Path,
    embodiment_id: str | None = None,
    *,
    lease_ttl_s: int = rebirth_host.DEFAULT_LEASE_TTL_S,
) -> None:
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    state.chmod(0o700)
    if not (state / "resource-fences.sqlite3").is_file():
        key = state / ".rebirth-test-fence-owner.pem"
        key.write_bytes(
            Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        key.chmod(0o600)
        signer = Ed25519Signer(key, "rebirth-test-cluster-owner")
        ResourceFenceStore.production(state, signer=signer, key_id=signer.key_id)
    if embodiment_id is None or (state / "admission-client.json").is_file():
        return
    identity = rebirth_host._installed_identity(state, embodiment_id)
    fixture = state.parent / f".synthetic-admission-{uuid.uuid4()}"
    fixture.mkdir(mode=0o700)

    def new_signer(name: str) -> Ed25519Signer:
        path = fixture / f"{name}.pem"
        path.write_bytes(
            Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        path.chmod(0o600)
        return Ed25519Signer(path, f"synthetic-{name}")

    authority_signer = new_signer("admission-authority")
    registrar = new_signer("matrix-registrar")
    holder = new_signer("embodiment-holder")
    authority = AdmissionAuthority(
        fixture / "authority-state",
        signer=authority_signer,
        holder_registrars={registrar.key_id: registrar.public_key},
    )
    socket_path = fixture / "run/admission.sock"
    server = AdmissionServer(socket_path, authority)
    thread = serve_in_thread(server)
    _DISPOSABLE_ADMISSION_SERVERS.append((server, thread))
    origin = identity["origin"]
    client = AdmissionClient(
        socket_path,
        holder_signer=holder,
        authority_key_id=authority_signer.key_id,
        authority_public_key=authority_signer.public_key,
        being_ref=identity["being_ref"],
        body_ref=origin["body_ref"],
        embodiment_id=origin["embodiment_id"],
        incarnation_id=origin["incarnation_id"],
        activation_id=identity["activation_id"],
        credential_id=identity["credential_id"],
        manifest_hash=identity["manifest_hash"],
        lease_ttl_s=lease_ttl_s,
    )
    now_ms = time.time_ns() // 1_000_000
    client.enroll(
        create_holder_enrollment(
            registrar,
            holder_key_id=holder.key_id,
            holder_pubkey=holder.public_key,
            being_ref=identity["being_ref"],
            body_ref=origin["body_ref"],
            embodiment_id=origin["embodiment_id"],
            incarnation_id=origin["incarnation_id"],
            activation_id=identity["activation_id"],
            credential_id=identity["credential_id"],
            manifest_hash=identity["manifest_hash"],
            issued_ms=now_ms,
            nonce=str(uuid.uuid4()),
        )
    )
    config = {
        "schema": rebirth_host.ADMISSION_CLIENT_SCHEMA,
        "endpoint": {
            "transport": "unix-local-fixture",
            "path": str(socket_path),
        },
        "holder_key_path": str(fixture / "embodiment-holder.pem"),
        "holder_key_id": holder.key_id,
        "authority_key_id": authority_signer.key_id,
        "authority_public_key": authority_signer.public_key,
        "lease_ttl_s": lease_ttl_s,
    }
    config_path = state / "admission-client.json"
    config_path.write_text(
        json.dumps(config, sort_keys=True, separators=(",", ":")), encoding="utf-8"
    )
    config_path.chmod(0o600)


@pytest.fixture
def short_tmp_path():
    with tempfile.TemporaryDirectory(prefix="dmc-rebirth-") as value:
        try:
            yield Path(value)
        finally:
            # Admission handlers may still be completing the supervisor's
            # final release.  Stop and join them before TemporaryDirectory
            # removes their SQLite state, never concurrently with teardown.
            _close_disposable_admission_servers()


def _descriptor(value: bytes) -> int:
    reader, writer = os.pipe()
    os.write(writer, value)
    os.close(writer)
    return reader


def _stop_rebirth_host(
    process: subprocess.Popen[bytes], *, timeout_s: float = 10
) -> tuple[bytes, bytes]:
    return rebirth_host.stop_rebirth_host(process, timeout_s=timeout_s)


def _rebirth_race_worker(
    state: str,
    embodiment_id: str,
    password: bytes,
    gate,
    stop,
    results,
) -> None:
    gate.wait()
    try:
        process, ready = rebirth_host.launch_rebirth_host(
            state, embodiment_id, _descriptor(password)
        )
    except rebirth_host.RebirthHostError as exception:
        results.put(("refused", str(exception)))
        return
    results.put(("ready", ready["admission"]["fencing_token"]))
    stop.wait(timeout=10)
    _stop_rebirth_host(process)


def _launcher_kill_worker(
    state: str, embodiment_id: str, password: bytes, results
) -> None:
    process, ready = rebirth_host.launch_rebirth_host(
        state,
        embodiment_id,
        _descriptor(password),
        admission_lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S,
    )
    results.put((process.pid, ready["admission"]["lease_expires_at_ms"]))
    while True:
        time.sleep(1)


def _ceremony(tmp_path: Path, *, now_ms: int = 1_800_000_000_000,
              provision_visibility: bool = True) -> dict:
    source = tmp_path / "source"
    source.mkdir(mode=0o700)
    profile = {
        "schema": PROFILE_SCHEMA,
        "embodiments": [
            {
                "label": label,
                "body_ref": f"cluster:{label}:compaii",
                "principal_id": f"compaii@{label}",
                "listen_host": "127.0.0.1",
                "listen_port": port,
                "advertised_endpoint": f"http://127.0.0.1:{port}/dm-peer/v1",
            }
            for label, port in (("host-a", 18686), ("host-b", 19686))
        ],
    }
    profile_path = source / "bootstrap-profile.json"
    profile_path.write_text(json.dumps(profile, sort_keys=True, separators=(",", ":")))
    root_password = b"h7-offline-root-password"
    passwords = {
        "host-a": b"h7-host-a-runtime-password",
        "host-b": b"h7-host-b-runtime-password",
    }
    output = source / "bootstrap"
    _create(
        output,
        profile_path,
        _descriptor(root_password),
        [
            f"{label}={_descriptor(password)}"
            for label, password in sorted(passwords.items())
        ],
    )
    authority_document = json.loads((output / "authority.json").read_bytes())
    authority = authority_from_document(authority_document)
    peers = {}
    peer_passwords = {}
    target_rows = []
    for label, port in (("host-a", 18686), ("host-b", 19686)):
        root = output / "runtimes" / label
        bundle = json.loads((root / "runtime.json").read_bytes())
        embodiment_id = bundle["local_origin"]["embodiment_id"]
        peers[embodiment_id] = root
        peer_passwords[embodiment_id] = passwords[label]
        target_rows.append(
            {
                "embodiment_id": embodiment_id,
                "endpoint": f"http://127.0.0.1:{port}/dm-peer/v1",
                "timeout_ms": 5_000,
            }
        )
    target_password = b"h7-fresh-target-password"
    preparation_root = source / "target-preparation"
    preparation = create_target_preparation(
        preparation_root,
        authority,
        {
            "schema": "dm.operator.rebirth-target-profile/v1",
            "label": "host-c",
            "body_ref": "cluster:host-c:compaii",
            "principal_id": "compaii@host-c",
            "listen_host": "127.0.0.1",
            "listen_port": 20686,
            "advertised_endpoint": "http://127.0.0.1:20686/dm-peer/v1",
            "targets": target_rows,
        },
        lambda: bytearray(target_password),
        created_at_ms=now_ms,
        expires_at_ms=now_ms + 60_000,
    )
    request = json.loads((preparation_root / "request.json").read_bytes())
    activation = authorize_from_root_custody(
        request,
        authority,
        output / "offline/root-custody.json",
        lambda: bytearray(root_password),
        issued_at_ms=now_ms + 10,
    )
    package = source / "target-package"
    activate_target_runtime(
        package,
        preparation_root,
        preparation,
        request,
        activation,
        json.loads((output / "runtimes/host-a/runtime.json").read_bytes()),
        lambda: bytearray(target_password),
    )
    if provision_visibility:
        for identity, root in peers.items():
            _provision_visibility(root, peer_passwords[identity], time.time_ns() // 1_000_000)
        _provision_visibility(package / "runtime", target_password, now_ms + 20)
    return {
        "package": package,
        "peers": peers,
        "peer_passwords": peer_passwords,
        "password": target_password,
        "activation": activation,
    }


def _provision_visibility(root: Path, password: bytes, now_ms: int) -> None:
    """Explicit native provisioning for these disposable, receive-only bodies."""
    descriptor = acquire_lock(root)
    try:
        def clock() -> int:
            return now_ms
        hosted = load_runtime(root, "runtime.json", lambda: bytearray(password),
                              clock=clock, egress=closed_visibility(clock=clock, catalog_mode="migrate"))
        hosted.egress.migrate_registered_catalogs(version=VISIBILITY_SCHEMA_VERSION)
        hosted.egress.validate_registered_catalogs()
    finally:
        os.close(descriptor)


def _install(tmp_path: Path, *, ceremony_now_ms: int = 1_800_000_000_000, **changes):
    fixture = _ceremony(tmp_path, now_ms=ceremony_now_ms)
    state = tmp_path / "cluster-state"
    state.mkdir(mode=0o700)
    values = {
        "state_dir": state,
        "package_dir": fixture["package"],
        "peer_roots": fixture["peers"],
        "idempotency_key": str(uuid.uuid4()),
    }
    values.update(changes)
    return fixture, state, values


def _spawn_matrix_host(state: Path, embodiment_id: str, password: bytes):
    _ensure_production_fences(state)
    password_read, password_write = os.pipe()
    ready_read, ready_write = os.pipe()
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "clusterctl.matrix_host",
            "--state-dir",
            str(state),
            "--embodiment-id",
            embodiment_id,
            "--password-fd",
            str(password_read),
            "--ready-fd",
            str(ready_write),
        ],
        pass_fds=(password_read, ready_write),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    os.close(password_read)
    os.close(ready_write)
    os.write(password_write, password)
    os.close(password_write)
    ready = os.read(ready_read, 64)
    os.close(ready_read)
    if ready != b"READY\n":
        _stdout, stderr = process.communicate(timeout=10)
        raise AssertionError(stderr)
    return process


def _operator_client(root: Path, profile: str = "observe") -> LocalClient:
    client_root = root if profile == "observe" else root / "operator-clients" / profile
    key_name = "client.key" if profile == "observe" else "capability.key"
    config = ClientConfig.load(
        client_root / "client.json", (client_root / key_name).read_bytes()
    )
    return LocalClient(root / "matrix.sock", config)


def test_recursive_package_install_preserves_owner_only_tree(short_tmp_path):
    source = short_tmp_path / "source"
    nested = source / "operator-clients" / "observe"
    nested.mkdir(parents=True, mode=0o700)
    source.chmod(0o700)
    nested.parent.chmod(0o700)
    nested.chmod(0o700)
    payload = nested / "client.json"
    payload.write_bytes(b"{}")
    payload.chmod(0o600)
    transient = nested / ".custody.json.lock"
    transient.write_bytes(b"")
    transient.chmod(0o600)

    target = short_tmp_path / "target"
    expected = rebirth._install_directory(source, target)

    assert expected == {
        "operator-clients/observe/client.json": hashlib.sha256(b"{}").hexdigest()
    }
    assert not (target / "operator-clients/observe/.custody.json.lock").exists()
    for directory in (
        target,
        target / "operator-clients",
        target / "operator-clients/observe",
    ):
        assert directory.stat().st_mode & 0o077 == 0
    assert (target / "operator-clients/observe/client.json").stat().st_mode & 0o077 == 0
    assert rebirth._install_directory(source, target) == expected


@pytest.mark.parametrize("unsafe_kind", ["symlink", "group-readable", "too-deep"])
def test_recursive_package_install_rejects_unsafe_source(short_tmp_path, unsafe_kind):
    source = short_tmp_path / "source"
    source.mkdir(mode=0o700)
    if unsafe_kind == "too-deep":
        parent = source
        for index in range(rebirth._MAX_PACKAGE_DEPTH + 1):
            parent = parent / f"level-{index}"
            parent.mkdir(mode=0o700)
        payload = parent / "client.json"
        payload.write_bytes(b"{}")
        payload.chmod(0o600)
    else:
        payload = source / "client.json"
        payload.write_bytes(b"{}")
        payload.chmod(0o640 if unsafe_kind == "group-readable" else 0o600)
        if unsafe_kind == "symlink":
            link = source / "linked.json"
            link.symlink_to(payload)

    with pytest.raises(
        rebirth.RebirthInstallError, match="rebirth_package_file_rejected"
    ):
        rebirth._install_directory(source, short_tmp_path / "target")


def test_recursive_package_install_rehashes_source_before_commit(
    short_tmp_path, monkeypatch
):
    source = short_tmp_path / "source"
    source.mkdir(mode=0o700)
    payload = source / "client.json"
    payload.write_bytes(b'{"version":1}')
    payload.chmod(0o600)
    original = rebirth._directory_files
    calls = 0

    def replace_after_manifest(path):
        nonlocal calls
        calls += 1
        if calls == 2:
            payload.write_bytes(b'{"version":2}')
            payload.chmod(0o600)
        return original(path)

    monkeypatch.setattr(rebirth, "_directory_files", replace_after_manifest)
    with pytest.raises(
        rebirth.RebirthInstallError, match="rebirth_package_file_replaced"
    ):
        rebirth._install_directory(source, short_tmp_path / "target")
    assert not (short_tmp_path / "target").exists()


def test_v7_snapshot_rejects_incomplete_profiles_and_excludes_all_client_keys(
    short_tmp_path,
):
    fixture = _ceremony(short_tmp_path)
    source = fixture["peers"][min(fixture["peers"])]
    bundle_path = source / "runtime.json"
    original_bundle = bundle_path.read_bytes()
    incomplete = json.loads(original_bundle)
    incomplete["capabilities"] = []
    bundle_path.write_bytes(canonical_bytes(incomplete))
    bundle_path.chmod(0o600)
    rejected = short_tmp_path / "incomplete-v7-snapshot"
    with pytest.raises(MatrixHostError, match="matrix_snapshot_source_unsafe"):
        create_portable_snapshot(source, rejected)
    assert not rejected.exists()
    bundle_path.write_bytes(original_bundle)
    bundle_path.chmod(0o600)

    client_secrets = [
        path.read_bytes()
        for path in source.rglob("*")
        if path.is_file() and path.name in {"client.key", "capability.key"}
    ]
    assert len(client_secrets) == 12
    restored_bundle = json.loads(original_bundle)
    ledger = source / restored_bundle["ledger"]
    ledger.write_bytes(b"")
    ledger.chmod(0o600)
    snapshot = short_tmp_path / "v7-snapshot"
    manifest = create_portable_snapshot(source, snapshot)
    copied = b"".join(
        path.read_bytes() for path in snapshot.rglob("*") if path.is_file()
    )
    assert all(secret not in copied for secret in client_secrets)
    assert {row["name"] for row in manifest["files"]}.isdisjoint(
        {"client.json", "client.key", "operator-clients", "host-clients"}
    )


def test_journaled_install_adds_stopped_target_and_loadable_empty_runtime(tmp_path):
    fixture, state, values = _install(tmp_path)
    result = rebirth.install_rebirth_package(**values)
    replay = rebirth.install_rebirth_package(**values)
    assert replay == result
    record = Registry(state).status(result["embodiment_id"])
    assert record["status"] == "stopped"
    assert record["current_incarnation_id"] is None
    assert matrix_client_root(state, result["embodiment_id"]).is_dir()
    root = matrix_root(state, result["embodiment_id"])
    hosted = load_runtime(
        root,
        "runtime.json",
        lambda: bytearray(fixture["password"]),
        clock=lambda: 1_800_000_000_020,
    )
    assert hosted.service.ledger.events() == []
    assert (
        hosted.service.ledger.local_origin["embodiment_id"] == result["embodiment_id"]
    )
    for peer_root in fixture["peers"].values():
        bundle = json.loads((peer_root / "runtime.json").read_bytes())
        assert bundle["manifest"]["revision"] == 2
        assert len(bundle["authority_history"]) == 1
        assert result["embodiment_id"] in {
            row["embodiment_id"] for row in bundle["peer_transport"]["targets"]
        }
    assert OperationJournal(state).list_all(limit=10)[0]["state"] == "completed"


@pytest.mark.parametrize("invalid_catalog", [False, True])
def test_stopped_visibility_provision_is_explicit_and_preserves_invalid_catalog(
    short_tmp_path, invalid_catalog, capsys
):
    fixture = _ceremony(short_tmp_path, now_ms=time.time_ns() // 1_000_000,
                        provision_visibility=False)
    state = short_tmp_path / "state"
    result = rebirth.install_rebirth_package(state, fixture["package"], fixture["peers"],
                                             idempotency_key=str(uuid.uuid4()))
    root = matrix_root(state, result["embodiment_id"])
    bundle_before = (root / "runtime.json").read_bytes()
    bundle = json.loads(bundle_before)
    catalog = root / bundle["peer_transport"]["exchange_filename"]
    if invalid_catalog:
        with closing(sqlite3.connect(catalog)) as database:
            database.execute("CREATE TABLE echo_v2_foreign (preserve TEXT)")
            database.commit()
        catalog.chmod(0o600)
        before = catalog.read_bytes()
    status = matrix_host.main([
        "--state-dir", str(state), "--embodiment-id", result["embodiment_id"],
        "--password-fd", str(_descriptor(fixture["password"])), "--provision-visibility",
    ])
    assert status == (1 if invalid_catalog else 0)
    assert not (root / bundle["socket"]).exists()
    assert (root / "runtime.json").read_bytes() == bundle_before
    assert Registry(state).status(result["embodiment_id"])["status"] == "stopped"
    if invalid_catalog:
        assert catalog.read_bytes() == before
    else:
        hosted = load_runtime(root, "runtime.json", lambda: bytearray(fixture["password"]),
                              clock=lambda: time.time_ns() // 1_000_000)
        assert hosted.service.ledger.events() == []
        assert "matrix_visibility_provisioned" in capsys.readouterr().err


def test_same_activation_with_a_new_idempotency_key_replays_one_result(tmp_path):
    _fixture, state, values = _install(tmp_path)
    result = rebirth.install_rebirth_package(**values)
    values["idempotency_key"] = str(uuid.uuid4())
    assert rebirth.install_rebirth_package(**values) == result
    assert len(OperationJournal(state).list_all(limit=10)) == 1
    assert (
        sum(event["action"] == "rebirth-install" for event in audit.read_events(state))
        == 1
    )


def test_concurrent_exact_invocations_converge_after_lock(tmp_path, monkeypatch):
    _fixture, state, values = _install(tmp_path)
    original_acquire_many = rebirth.acquire_many
    second_arrived = threading.Event()
    first_finished = threading.Event()
    ordinal_lock = threading.Lock()
    ordinal = 0

    @contextmanager
    def serialized_acquire(*args, **kwargs):
        nonlocal ordinal
        with ordinal_lock:
            current = ordinal
            ordinal += 1
        if current == 0:
            assert second_arrived.wait(timeout=10)
            with original_acquire_many(*args, **kwargs) as acquired:
                yield acquired
            first_finished.set()
        else:
            second_arrived.set()
            assert first_finished.wait(timeout=10)
            with original_acquire_many(*args, **kwargs) as acquired:
                yield acquired

    monkeypatch.setattr(rebirth, "acquire_many", serialized_acquire)
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(rebirth.install_rebirth_package, **values) for _ in range(2)
        ]
        results = [future.result(timeout=20) for future in futures]
    assert results[0] == results[1]
    assert len(OperationJournal(state).list_all(limit=10)) == 1
    assert (
        sum(event["action"] == "rebirth-install" for event in audit.read_events(state))
        == 1
    )


def test_cli_installs_exact_peer_set_and_emits_receipt(tmp_path, capsys):
    fixture, state, values = _install(tmp_path)
    arguments = [
        "--state-dir",
        str(state),
        "rebirth-install",
        "--package-dir",
        str(fixture["package"]),
        "--idempotency-key",
        values["idempotency_key"],
        "--json",
    ]
    for embodiment_id, root in sorted(fixture["peers"].items()):
        arguments.extend(("--peer", f"{embodiment_id}={root}"))
    assert cli.run(arguments) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "installed-stopped"
    assert Registry(state).status(result["embodiment_id"])["status"] == "stopped"


def test_supervisor_starts_exact_authorized_incarnation_and_restarts(short_tmp_path):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(state, installed["embodiment_id"])
    process, ready = rebirth_host.launch_rebirth_host(
        state,
        installed["embodiment_id"],
        _descriptor(fixture["password"]),
    )
    try:
        assert ready["state"] == "running-ready"
        assert ready["incarnation_id"] == installed["incarnation_id"]
        assert ready["embodiment_id"] in ready["active_embodiment_ids"]
        registered = Registry(state).status(ready["embodiment_id"])
        assert registered["status"] == "running"
        assert registered["current_incarnation_id"] == ready["incarnation_id"]
        assert fixture["password"] not in b"\0".join(
            str(argument).encode() for argument in process.args
        )
        assert (
            fixture["password"] not in Path(f"/proc/{process.pid}/environ").read_bytes()
        )
    finally:
        _stdout, stderr = _stop_rebirth_host(process)
        assert process.returncode == 0, stderr

    client = rebirth_host._configured_admission_client(
        state, rebirth_host._installed_identity(state, installed["embodiment_id"])
    )
    deadline = time.monotonic() + 5
    while client.position()["current"] is True and time.monotonic() < deadline:
        time.sleep(0.01)
    assert client.position()["current"] is False
    defaults = state / "admission-client.json"
    selected = state / "body-admission-client.json"
    with open(selected, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
        out.write(defaults.read_bytes())
    # A different body's default must not supply credentials to this launch.
    defaults.write_bytes(b"{}")
    restarted, replay = rebirth_host.launch_rebirth_host(
        state,
        installed["embodiment_id"],
        _descriptor(fixture["password"]),
        admission_client_config=selected,
    )
    assert defaults.read_bytes() == b"{}"
    try:
        assert {key: value for key, value in replay.items() if key != "admission"} == {
            key: value for key, value in ready.items() if key != "admission"
        }
        assert (
            replay["admission"]["fencing_token"] > ready["admission"]["fencing_token"]
        )
        assert len(OperationJournal(state).list_all(limit=10)) == 2
        assert (
            sum(
                event["action"] == "rebirth-start" for event in audit.read_events(state)
            )
            == 1
        )
    finally:
        _stdout, stderr = _stop_rebirth_host(restarted)
        assert restarted.returncode == 0, stderr


def test_rebirth_host_preserves_install_anchor_only_through_allowed_successors():
    def manifest(own, sibling="s0"):
        return {"embodiments": [{"embodiment_id": "own", "incarnation_id": own},
                                {"embodiment_id": "sibling", "incarnation_id": sibling}]}

    def epoch(previous, kind, before=manifest("i1")):
        return {"successor": {"previous_manifest_hash": previous, "schema": kind}, "manifest": before}

    enrollment = "dm.we.embodiment-enrollment/v1"
    retirement = "dm.we.embodiment-retirement/v1"
    recovery = "dm.we.recovery-rebirth/v1"
    history = [epoch("prior", recovery, manifest("i0")), epoch("install", retirement),
               epoch("retired", enrollment)]
    predecessors = rebirth_host._verified_start_predecessors
    assert predecessors(history, manifest("i1"), "own") == {"install", "retired"}
    assert not predecessors([], manifest("i1"), "own")
    # This body's own recovery or restart ends the chain; a sibling's does not.
    assert not predecessors(history + [epoch("current", recovery)], manifest("i2"), "own")
    assert predecessors(history + [epoch("current", recovery)], manifest("i1", "s1"), "own") == {
        "install", "retired", "current"}


def test_supervisor_fails_closed_without_shared_admission(short_tmp_path):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    descriptor = _descriptor(fixture["password"])
    with pytest.raises(rebirth_host.RebirthHostError, match="admission_config_missing"):
        rebirth_host.launch_rebirth_host(state, installed["embodiment_id"], descriptor)
    with pytest.raises(OSError):
        os.read(descriptor, 1)
    assert Registry(state).status(installed["embodiment_id"])["status"] == "stopped"


def test_repeated_clean_restart_has_no_socket_or_admission_race(short_tmp_path):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(state, installed["embodiment_id"])
    identity = rebirth_host._installed_identity(state, installed["embodiment_id"])
    tokens = []
    for _iteration in range(8):
        process, ready = rebirth_host.launch_rebirth_host(
            state,
            installed["embodiment_id"],
            _descriptor(fixture["password"]),
        )
        supervisor = rebirth_host._SUPERVISORS[process.pid]
        tokens.append(ready["admission"]["fencing_token"])
        _stdout, stderr = _stop_rebirth_host(process)
        assert process.returncode == 0, stderr
        assert supervisor._finished.is_set()
        assert not supervisor.thread.is_alive()
        observer = rebirth_host._configured_admission_client(state, identity)
        assert observer.position()["current"] is False
    assert tokens == sorted(tokens)
    assert len(set(tokens)) == len(tokens)


def test_shared_admission_allows_only_one_ready_across_state_dirs(short_tmp_path):
    fixture, state_a, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    state_b = short_tmp_path / "cloned-state"
    shutil.copytree(state_a, state_b)
    _ensure_production_fences(state_a, installed["embodiment_id"])
    _ensure_production_fences(state_b)
    config_b = state_b / "admission-client.json"
    config_b.write_bytes((state_a / "admission-client.json").read_bytes())
    config_b.chmod(0o600)

    context = multiprocessing.get_context("spawn")
    gate = context.Barrier(3)
    stop = context.Event()
    results = context.Queue()
    workers = [
        context.Process(
            target=_rebirth_race_worker,
            args=(
                str(state),
                installed["embodiment_id"],
                fixture["password"],
                gate,
                stop,
                results,
            ),
        )
        for state in (state_a, state_b)
    ]
    outcomes = []
    try:
        for worker in workers:
            worker.start()
        gate.wait()
        outcomes = [results.get(timeout=30) for _ in workers]
    finally:
        stop.set()
        for worker in workers:
            worker.join(timeout=15)
        for worker in workers:
            if worker.is_alive():
                worker.kill()
                worker.join(timeout=5)
        results.close()
        results.join_thread()
    assert all(worker.exitcode == 0 for worker in workers)
    assert sorted(outcome[0] for outcome in outcomes) == ["ready", "refused"]
    refusal = next(value for outcome, value in outcomes if outcome == "refused")
    assert refusal == "rebirth_host_admission_refused"


def test_supervisor_stops_runtime_before_lease_expiry_on_authority_loss(
    short_tmp_path, monkeypatch
):
    lease_ttl_s = rebirth_host.DEFAULT_LEASE_TTL_S
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(
        state, installed["embodiment_id"], lease_ttl_s=lease_ttl_s
    )
    process, ready = rebirth_host.launch_rebirth_host(
        state,
        installed["embodiment_id"],
        _descriptor(fixture["password"]),
        admission_lease_ttl_s=lease_ttl_s,
    )
    supervisor = rebirth_host._SUPERVISORS[process.pid]
    server, thread = _DISPOSABLE_ADMISSION_SERVERS.pop()
    started = time.monotonic()
    real_time_ns = time.time_ns
    # Simulate the host wall clock stepping ten seconds backwards after READY.
    # Lease supervision must use elapsed monotonic time only.
    monkeypatch.setattr(time, "time_ns", lambda: real_time_ns() - 10_000_000_000)
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)
    _stdout, stderr = process.communicate(timeout=lease_ttl_s)
    rebirth_host.wait_rebirth_host_shutdown(process, timeout_s=5)
    assert process.returncode == -signal.SIGKILL, stderr
    assert supervisor.termination_reason == "admission-renew-failed"
    assert time.monotonic() - started < lease_ttl_s * 3 / 4
    assert ready["admission"]["lease_expires_at_ms"] > 0


@pytest.mark.parametrize('response_lost_after_commit', [False, True])
def test_supervisor_recovers_one_transport_failure_with_fresh_signed_position(
    short_tmp_path, monkeypatch, response_lost_after_commit,
):
    from clusterctl.admission import AdmissionUnavailable

    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(
        state, installed['embodiment_id'], lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S
    )
    identity = rebirth_host._installed_identity(state, installed['embodiment_id'])
    client = rebirth_host._configured_admission_client(state, identity)
    real_renew = client.renew
    recovered = threading.Event()
    attempts = []
    committed = []

    def interrupt_once(*, ttl_s, **kwargs):
        attempts.append(True)
        if len(attempts) == 1:
            if response_lost_after_commit:
                committed.append(real_renew(ttl_s=ttl_s, **kwargs))
            raise AdmissionUnavailable('admission round-trip deadline expired')
        receipt = real_renew(ttl_s=ttl_s, **kwargs)
        committed.append(receipt)
        recovered.set()
        return receipt

    monkeypatch.setattr(client, 'renew', interrupt_once)
    process, ready = rebirth_host.launch_rebirth_host(
        state, installed['embodiment_id'], _descriptor(fixture['password']),
        admission_client=client, admission_lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S,
    )
    supervisor = rebirth_host._SUPERVISORS[process.pid]
    try:
        assert recovered.wait(timeout=_REAL_RUNTIME_LEASE_TTL_S / 2)
        with supervisor._condition:
            assert supervisor._condition.wait_for(
                lambda: supervisor.receipt == committed[-1], timeout=1
            )
        assert process.poll() is None and len(attempts) == 2
        assert supervisor.termination_reason is None
        assert supervisor.renewal_failure is None
        # A lost committed response is followed by a fresh position/CAS, not
        # another submission of the original expected epoch/authorization.
        assert committed[-1]['fencing_token'] == (
            ready['admission']['fencing_token'] + 1 + response_lost_after_commit
        )
        current = client.current()
        assert current and current['session_id'] == client.session_id
        assert current['fencing_token'] == committed[-1]['fencing_token']
    finally:
        _stop_rebirth_host(process)


def test_supervisor_tolerates_a_transiently_slow_real_authority(short_tmp_path):
    """A busy signed authority answers slower than the ordinary round-trip bound.

    The real client times out, the supervisor backs off and retries with a
    budget-derived longer bound, and the body keeps running on a fresh signed
    position/CAS. Before this change the same latency exhausted a fixed attempt
    count and killed the runtime while its lease was still confirmed.
    """
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(
        state, installed['embodiment_id'], lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S
    )
    server, _thread = _DISPOSABLE_ADMISSION_SERVERS[-1]
    real_dispatch = server.authority.dispatch
    slow = threading.Event()
    slow_left = [5]
    lock = threading.Lock()

    def busy_dispatch(request):
        with lock:
            delay = slow.is_set() and slow_left[0] > 0
            if delay:
                slow_left[0] -= 1
        if delay:
            # Longer than the ordinary 1s bound for a 10s lease, shorter than
            # the remaining confirmed budget.
            time.sleep(1.4)
        return real_dispatch(request)

    server.authority.dispatch = busy_dispatch
    identity = rebirth_host._installed_identity(state, installed['embodiment_id'])
    client = rebirth_host._configured_admission_client(state, identity)
    real_renew = client.renew
    renewed = []

    def observed_renew(*, ttl_s, **kwargs):
        receipt = real_renew(ttl_s=ttl_s, **kwargs)
        renewed.append(receipt)
        return receipt

    client.renew = observed_renew
    process, ready = rebirth_host.launch_rebirth_host(
        state, installed['embodiment_id'], _descriptor(fixture['password']),
        admission_client=client, admission_lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S,
    )
    supervisor = rebirth_host._SUPERVISORS[process.pid]
    slow.set()
    try:
        deadline = time.monotonic() + _REAL_RUNTIME_LEASE_TTL_S
        while not renewed and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert renewed, supervisor.renewal_failure
        with lock:
            slow_left[0] = 0
        assert process.poll() is None
        assert supervisor.termination_reason is None
        current = client.current()
        assert current and current['session_id'] == client.session_id
        assert current['fencing_token'] > ready['admission']['fencing_token']
    finally:
        server.authority.dispatch = real_dispatch
        _stop_rebirth_host(process)


def test_monotonic_watchdog_kills_while_renew_round_trip_is_stuck():
    class StuckClient:
        session_id = "test-session"

        def renew(self, *, ttl_s):
            del ttl_s
            time.sleep(1.5)
            raise rebirth_host.AdmissionError("stuck authority")

        def release(self):
            raise rebirth_host.AdmissionError("stuck authority")

    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    started = time.monotonic()
    supervisor = rebirth_host._AdmissionSupervisor(
        process,
        StuckClient(),  # type: ignore[arg-type]
        {"lease_expires_at_ms": -10_000_000},
        1,
        lease_started_monotonic=started,
    )
    supervisor.start()
    _stdout, _stderr = process.communicate(timeout=2)
    assert process.returncode == -signal.SIGKILL
    assert time.monotonic() - started < 0.9
    supervisor.thread.join(timeout=3)


def test_graceful_stop_waits_for_inflight_renew_then_releases(
    short_tmp_path, monkeypatch
):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(
        state,
        installed["embodiment_id"],
        lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S,
    )
    identity = rebirth_host._installed_identity(state, installed["embodiment_id"])
    client = rebirth_host._configured_admission_client(state, identity)
    real_renew = client.renew
    block_renew = threading.Event()
    renew_started = threading.Event()
    allow_renew = threading.Event()

    def controlled_renew(*, ttl_s):
        if not block_renew.is_set():
            return real_renew(ttl_s=ttl_s)
        renew_started.set()
        assert allow_renew.wait(timeout=2)
        return real_renew(ttl_s=ttl_s)

    monkeypatch.setattr(client, "renew", controlled_renew)
    process, _ready = rebirth_host.launch_rebirth_host(
        state,
        installed["embodiment_id"],
        _descriptor(fixture["password"]),
        admission_client=client,
        admission_lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S,
    )
    supervisor = rebirth_host._SUPERVISORS[process.pid]
    block_renew.set()
    assert renew_started.wait(timeout=_REAL_RUNTIME_LEASE_TTL_S / 2)
    with ThreadPoolExecutor(max_workers=1) as executor:
        stopped = executor.submit(rebirth_host.stop_rebirth_host, process, timeout_s=5)
        deadline = time.monotonic() + 1
        while not supervisor.shutdown_requested and time.monotonic() < deadline:
            time.sleep(0.01)
        assert supervisor.shutdown_requested is True
        assert supervisor.shutdown_signal_sent is False
        assert process.poll() is None
        allow_renew.set()
        _stdout, stderr = stopped.result(timeout=5)
    assert process.returncode == 0, stderr
    assert supervisor.shutdown_signal_sent is True
    assert supervisor.termination_reason == "graceful-shutdown"
    observer = rebirth_host._configured_admission_client(state, identity)
    assert observer.position()["current"] is False


def test_graceful_stop_drains_an_inflight_peer_request_and_releases(
    short_tmp_path,
):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(state, installed["embodiment_id"])
    identity = rebirth_host._installed_identity(state, installed["embodiment_id"])
    process, _ready = rebirth_host.launch_rebirth_host(
        state,
        installed["embodiment_id"],
        _descriptor(fixture["password"]),
    )
    supervisor = rebirth_host._SUPERVISORS[process.pid]
    child_fds = Path(f"/proc/{process.pid}/fd")
    baseline_fds = len(list(child_fds.iterdir()))
    connection = socket.create_connection(("127.0.0.1", 20686), timeout=2)
    try:
        connection.sendall(
            b"POST /dm-peer/v1 HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/vnd.daimon.peer+jcs\r\n"
            b"Content-Length: 1\r\n\r\n"
        )
        deadline = time.monotonic() + 2
        while len(list(child_fds.iterdir())) <= baseline_fds and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(list(child_fds.iterdir())) > baseline_fds

        with ThreadPoolExecutor(max_workers=1) as executor:
            stopped = executor.submit(
                rebirth_host.stop_rebirth_host, process, timeout_s=10
            )
            deadline = time.monotonic() + 2
            while not supervisor.shutdown_signal_sent and time.monotonic() < deadline:
                time.sleep(0.01)
            assert supervisor.shutdown_requested is True
            assert supervisor.shutdown_signal_sent is True
            # Complete the already accepted request while the daemon drains.
            connection.sendall(b"x")
            _stdout, stderr = stopped.result(timeout=10)
    finally:
        connection.close()
        if process.poll() is None:
            rebirth_host.stop_rebirth_host(process, timeout_s=10)
    assert process.returncode == 0, stderr
    assert supervisor.termination_reason == "graceful-shutdown"
    observer = rebirth_host._configured_admission_client(state, identity)
    assert observer.position()["current"] is False


def test_stop_during_committed_renew_response_loss_fails_closed_and_releases(
    short_tmp_path, monkeypatch
):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(
        state,
        installed["embodiment_id"],
        lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S,
    )
    identity = rebirth_host._installed_identity(state, installed["embodiment_id"])
    client = rebirth_host._configured_admission_client(state, identity)
    real_renew = client.renew
    renew_committed = threading.Event()
    inject_response_loss = threading.Event()
    allow_response_loss = threading.Event()

    def renew_then_lose_response(*, ttl_s):
        receipt = real_renew(ttl_s=ttl_s)
        if not inject_response_loss.is_set():
            return receipt
        renew_committed.set()
        assert allow_response_loss.wait(timeout=2)
        raise rebirth_host.AdmissionError("renew response lost")

    monkeypatch.setattr(client, "renew", renew_then_lose_response)
    process, _ready = rebirth_host.launch_rebirth_host(
        state,
        installed["embodiment_id"],
        _descriptor(fixture["password"]),
        admission_client=client,
        admission_lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S,
    )
    supervisor = rebirth_host._SUPERVISORS[process.pid]
    inject_response_loss.set()
    assert renew_committed.wait(timeout=_REAL_RUNTIME_LEASE_TTL_S / 2)
    with ThreadPoolExecutor(max_workers=1) as executor:
        stopped = executor.submit(rebirth_host.stop_rebirth_host, process, timeout_s=5)
        deadline = time.monotonic() + 1
        while not supervisor.shutdown_requested and time.monotonic() < deadline:
            time.sleep(0.01)
        assert supervisor.shutdown_requested is True
        assert supervisor.shutdown_signal_sent is False
        allow_response_loss.set()
        _stdout, stderr = stopped.result(timeout=5)
    assert process.returncode == -signal.SIGKILL, stderr
    assert not supervisor.thread.is_alive()
    assert supervisor.termination_reason == "admission-renew-failed"
    observer = rebirth_host._configured_admission_client(state, identity)
    deadline = time.monotonic() + 2
    while observer.position()["current"] is True and time.monotonic() < deadline:
        time.sleep(0.01)
    assert observer.position()["current"] is False


def test_launcher_sigkill_cannot_leave_executing_orphan_beyond_lease(
    short_tmp_path,
):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(
        state,
        installed["embodiment_id"],
        lease_ttl_s=_REAL_RUNTIME_LEASE_TTL_S,
    )
    context = multiprocessing.get_context("spawn")
    results = context.Queue()
    launcher = context.Process(
        target=_launcher_kill_worker,
        args=(
            str(state),
            installed["embodiment_id"],
            fixture["password"],
            results,
        ),
    )
    launcher.start()
    child_pid, lease_expires_at_ms = results.get(timeout=20)
    os.kill(launcher.pid, signal.SIGKILL)
    launcher.join(timeout=5)
    assert launcher.exitcode == -signal.SIGKILL
    deadline = time.monotonic() + _REAL_RUNTIME_LEASE_TTL_S / 2
    executing = True
    while time.monotonic() < deadline:
        stat_path = Path(f"/proc/{child_pid}/stat")
        if not stat_path.exists():
            executing = False
            break
        try:
            executing = stat_path.read_text().split()[2] != "Z"
        except (FileNotFoundError, ProcessLookupError):
            executing = False
        if not executing:
            break
        time.sleep(0.02)
    assert executing is False
    assert time.time_ns() // 1_000_000 < lease_expires_at_ms


def test_missing_external_tribe_selection_is_refused_before_start(short_tmp_path):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    group_root = short_tmp_path / "owner-output" / "tribe"
    group_root.mkdir(parents=True, mode=0o700)
    embodiment = installed["embodiment_id"]

    with pytest.raises(rebirth_host.RebirthHostError, match="rebirth_host_tribe_preflight_refused"):
        rebirth_host.launch_rebirth_host(
            state, embodiment, _descriptor(fixture["password"]), tribe_root=group_root
        )

    assert Registry(state).status(embodiment)["status"] == "stopped"
    assert OperationJournal(state).open_operations() == []


def test_admission_is_rechecked_before_first_runtime_effect(
    short_tmp_path, monkeypatch
):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(state, installed["embodiment_id"])
    identity = rebirth_host._installed_identity(state, installed["embodiment_id"])
    client = rebirth_host._configured_admission_client(state, identity)
    monkeypatch.setattr(client, "current", lambda: None)

    def forbidden_spawn(*_args, **_kwargs):
        raise AssertionError("runtime spawn crossed a lost admission boundary")

    monkeypatch.setattr(rebirth_host.subprocess, "Popen", forbidden_spawn)
    with pytest.raises(rebirth_host.RebirthHostError, match="lost_before_effect"):
        rebirth_host.launch_rebirth_host(
            state,
            installed["embodiment_id"],
            _descriptor(fixture["password"]),
            admission_client=client,
            admission_lease_ttl_s=3,
        )
    assert Registry(state).status(installed["embodiment_id"])["status"] == "stopped"


def test_registry_start_is_compensated_if_admission_is_lost_in_race(
    short_tmp_path, monkeypatch
):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(state, installed["embodiment_id"])
    identity = rebirth_host._installed_identity(state, installed["embodiment_id"])
    client = rebirth_host._configured_admission_client(state, identity)
    original_start = Registry.start

    def start_then_lose_admission(self, *args, **kwargs):
        result = original_start(self, *args, **kwargs)
        client.release()
        return result

    monkeypatch.setattr(Registry, "start", start_then_lose_admission)

    def forbidden_spawn(*_args, **_kwargs):
        raise AssertionError("runtime spawned after admission loss")

    monkeypatch.setattr(rebirth_host.subprocess, "Popen", forbidden_spawn)
    with pytest.raises(rebirth_host.RebirthHostError, match="lost_after_registry"):
        rebirth_host.launch_rebirth_host(
            state,
            installed["embodiment_id"],
            _descriptor(fixture["password"]),
            admission_client=client,
            admission_lease_ttl_s=3,
        )
    registered = Registry(state).status(installed["embodiment_id"])
    assert registered["status"] == "stopped"
    assert registered["current_incarnation_id"] is None
    assert all(
        row["incarnation_id"] != installed["incarnation_id"]
        for row in registered["incarnations"]
    )
    journaled = OperationJournal(state).open_operations()[0]
    assert journaled["state"] == "runtime-dispatching"
    assert journaled["runtime_observation"] == {
        "registry_start_compensated": True,
        "embodiment_id": installed["embodiment_id"],
        "incarnation_id": installed["incarnation_id"],
        "reason": "rebirth_host_admission_lost_after_registry",
    }


def test_failed_password_resumes_same_admitted_incarnation(short_tmp_path):
    fixture, state, values = _install(
        short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000
    )
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(state, installed["embodiment_id"])
    with pytest.raises(rebirth_host.RebirthHostError, match="startup"):
        rebirth_host.launch_rebirth_host(
            state,
            installed["embodiment_id"],
            _descriptor(b"incorrect-target-password"),
        )
    record = Registry(state).status(installed["embodiment_id"])
    assert record["status"] == "running"
    assert record["current_incarnation_id"] == installed["incarnation_id"]
    pending = OperationJournal(state).open_operations()
    assert pending[0]["operation"] == "rebirth-start"
    assert pending[0]["state"] == "runtime-dispatching"

    process, result = rebirth_host.launch_rebirth_host(
        state,
        installed["embodiment_id"],
        _descriptor(fixture["password"]),
    )
    try:
        assert result["state"] == "running-ready"
        assert OperationJournal(state).open_operations() == []
    finally:
        _stdout, stderr = _stop_rebirth_host(process)
        assert process.returncode == 0, stderr


def test_three_processes_exchange_new_origin_events_without_implicit_adoption(
    short_tmp_path,
):
    now_ms = time.time_ns() // 1_000_000
    fixture, state, values = _install(short_tmp_path, ceremony_now_ms=now_ms)
    registry = Registry(state)
    hosted_peers = {}
    for embodiment_id, source in fixture["peers"].items():
        target = matrix_root(state, embodiment_id)
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        target.parent.chmod(0o700)
        shutil.copytree(source, target)
        bundle = json.loads((target / "runtime.json").read_bytes())
        origin = bundle["local_origin"]
        registry.register(
            body_ref=origin["body_ref"], embodiment_id=origin["embodiment_id"]
        )
        registry.start(
            origin["embodiment_id"],
            incarnation_id=origin["incarnation_id"],
            started_at_ms=now_ms,
        )
        hosted_peers[embodiment_id] = target
    values["peer_roots"] = hosted_peers
    installed = rebirth.install_rebirth_package(**values)
    _ensure_production_fences(state, installed["embodiment_id"])

    processes: list[tuple[str, subprocess.Popen[bytes]]] = []
    target_supervisor = None
    try:
        for embodiment_id, root in hosted_peers.items():
            processes.append(
                (
                    f"peer:{embodiment_id}",
                    _spawn_matrix_host(
                        state,
                        embodiment_id,
                        fixture["peer_passwords"][embodiment_id],
                    ),
                )
            )
            assert (
                _operator_client(root).runtime_status()[1]["result"]["integrity"]
                == "ok"
            )
        target_process, ready = rebirth_host.launch_rebirth_host(
            state,
            installed["embodiment_id"],
            _descriptor(fixture["password"]),
        )
        target_supervisor = rebirth_host._SUPERVISORS[target_process.pid]
        processes.append((f"target:{installed['embodiment_id']}", target_process))
        target_root = matrix_root(state, installed["embodiment_id"])
        target_client = _operator_client(target_root)
        target_weave_client = _operator_client(target_root, "weave")
        peer_id = min(hosted_peers)
        peer_client = _operator_client(hosted_peers[peer_id])
        peer_weave_client = _operator_client(hosted_peers[peer_id], "weave")
        assert ready["active_embodiment_ids"] == sorted(
            [*hosted_peers, installed["embodiment_id"]]
        )
        assert target_client.scope_we()[1]["result"]["partial"] is False

        target_observation = target_client.we_observe(
            {
                "subject": "h8-target-origin",
                "payload": {"summary": "fresh embodiment event"},
                "sensitivity": "shareable",
                "causal_parents": [],
                "occurred_at_ms": now_ms + 20,
                "event_id": None,
            },
            request_id=str(uuid.uuid4()),
        )[1]["result"]["event"]
        pull_params = {
            "sync_request_id": str(uuid.uuid4()),
            "target_embodiment_id": installed["embodiment_id"],
            "limit": 16,
        }
        request_id = str(uuid.uuid4())
        prepared_pull = peer_weave_client.prepare(
            "we.sync.peer-pull", pull_params, request_id=request_id
        )
        first_pull = peer_weave_client.send(prepared_pull)
        assert first_pull["ok"] is True
        assert first_pull["result"]["events"] == 1
        assert peer_weave_client.send(prepared_pull) == first_pull

        peer_observation = peer_client.we_observe(
            {
                "subject": "h8-existing-origin",
                "payload": {"summary": "existing embodiment event"},
                "sensitivity": "shareable",
                "causal_parents": [],
                "occurred_at_ms": now_ms + 21,
                "event_id": None,
            },
            request_id=str(uuid.uuid4()),
        )[1]["result"]["event"]
        reverse = target_weave_client.sync_peer_pull(
            {
                "sync_request_id": str(uuid.uuid4()),
                "target_embodiment_id": peer_id,
                "limit": 16,
            },
            request_id=str(uuid.uuid4()),
        )[1]
        assert reverse["ok"] is True
        assert reverse["result"]["events"] >= 1
        target_projection = target_weave_client.projection_rebuild()[1]["result"]
        peer_projection = peer_weave_client.projection_rebuild()[1]["result"]
        assert (
            next(
                row
                for row in target_projection["entries"]
                if row["event_id"] == peer_observation["event_id"]
            )["state"]
            == "pending"
        )
        assert (
            next(
                row
                for row in peer_projection["entries"]
                if row["event_id"] == target_observation["event_id"]
            )["state"]
            == "pending"
        )
    finally:
        stop_failures = []
        stop_results = []
        for role, process in reversed(processes):
            try:
                _stdout, stderr = _stop_rebirth_host(process)
            except BaseException as exception:
                stop_failures.append(
                    {
                        "role": role,
                        "pid": process.pid,
                        "returncode": process.poll(),
                        "exception": repr(exception),
                    }
                )
                continue
            stop_results.append(
                {
                    "role": role,
                    "pid": process.pid,
                    "returncode": process.returncode,
                    "stderr": stderr,
                }
            )
            if process.returncode != 0 or b'"code":"stopped"' not in stderr:
                stop_failures.append(stop_results[-1])
        if target_supervisor is not None:
            target_supervisor.thread.join(timeout=10)
            assert not target_supervisor.thread.is_alive()
            assert target_supervisor.shutdown_requested is True
            assert target_supervisor.shutdown_signal_sent is True
            assert target_supervisor.termination_reason == "graceful-shutdown"
        assert stop_failures == []
        assert {row["role"] for row in stop_results} == {
            *(f"peer:{embodiment_id}" for embodiment_id in hosted_peers),
            f"target:{installed['embodiment_id']}",
        }


@pytest.mark.parametrize(
    "boundary",
    [
        "after-plan",
        "after-runtime-dispatch",
        "after-target-install",
        "after-first-peer-update",
        "after-runtime-observation",
        "after-registry",
        "after-audit",
        "after-completed",
    ],
)
def test_crash_and_response_loss_resume_one_exact_install(
    tmp_path, monkeypatch, boundary
):
    _fixture, state, values = _install(tmp_path)
    crashed = False

    def fail(name, _record):
        nonlocal crashed
        matches = name == boundary or (
            boundary == "after-first-peer-update"
            and name.startswith("after-peer-update:")
        )
        if matches and not crashed:
            crashed = True
            raise SimulatedCrash

    monkeypatch.setattr(rebirth, "_MUTATION_BOUNDARY_HOOK", fail)
    with pytest.raises(SimulatedCrash):
        rebirth.install_rebirth_package(**values)
    monkeypatch.setattr(rebirth, "_MUTATION_BOUNDARY_HOOK", None)
    result = rebirth.install_rebirth_package(**values)
    assert result["state"] == "installed-stopped"
    assert OperationJournal(state).list_all(limit=10)[0]["state"] == "completed"
    assert Registry(state).status(result["embodiment_id"])["status"] == "stopped"
    events = audit.read_events(state)
    assert sum(event["action"] == "rebirth-install" for event in events) == 1


def test_changed_package_or_incomplete_peer_set_fails_before_install(tmp_path):
    fixture, state, values = _install(tmp_path)
    missing = dict(values)
    missing["peer_roots"] = dict(list(fixture["peers"].items())[:1])
    with pytest.raises(rebirth.RebirthInstallError, match="peer_set_mismatch"):
        rebirth.install_rebirth_package(**missing)
    assert not (state / "matrix").exists()

    values["idempotency_key"] = str(uuid.uuid4())
    rebirth.install_rebirth_package(**values)
    receipt_path = fixture["package"] / "receipt.json"
    receipt = json.loads(receipt_path.read_bytes())
    receipt["successor_manifest_hash"] = "0" * 64
    receipt_path.write_text(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
    with pytest.raises(rebirth.RebirthInstallError, match="receipt_rejected"):
        rebirth.install_rebirth_package(
            state,
            fixture["package"],
            fixture["peers"],
            idempotency_key=str(uuid.uuid4()),
        )


def test_public_distributed_rollout_contains_no_target_custody(tmp_path, capsys):
    fixture, state, _values = _install(tmp_path)
    output = state / "public" / "rollout.json"
    assert (
        cli.run(
            [
                "--state-dir",
                str(state),
                "rebirth-rollout-create",
                "--package-dir",
                str(fixture["package"]),
                "--output",
                str(output),
                "--json",
            ]
        )
        == 0
    )
    rollout = json.loads(capsys.readouterr().out)
    assert (
        distributed_rebirth.create_rollout_bundle(fixture["package"], output) == rollout
    )
    assert rollout["participant_embodiment_ids"] == sorted(fixture["peers"])
    assert rollout["target"]["embodiment_id"] not in fixture["peers"]
    raw = output.read_bytes()
    assert raw == json.dumps(rollout, sort_keys=True, separators=(",", ":")).encode()
    assert fixture["password"] not in raw
    assert b"keystore" not in raw.lower()
    assert b"client.key" not in raw.lower()
    assert output.stat().st_mode & 0o077 == 0

    changed = json.loads(raw)
    changed["target"]["advertised_endpoint"] += "/changed"
    with pytest.raises(
        distributed_rebirth.DistributedRebirthError, match="rollout_id_mismatch"
    ):
        distributed_rebirth.validate_rollout(changed)


def test_peer_rollout_waits_for_authenticated_restarted_daemon(short_tmp_path):
    now_ms = time.time_ns() // 1_000_000
    fixture, state, _values = _install(short_tmp_path, ceremony_now_ms=now_ms)
    _ensure_production_fences(state)
    rollout = distributed_rebirth.create_rollout_bundle(fixture["package"])
    peer_id = min(fixture["peers"])
    source = fixture["peers"][peer_id]
    target = matrix_root(state, peer_id)
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    target.parent.chmod(0o700)
    shutil.copytree(source, target)
    client_target = matrix_client_root(state, peer_id)
    client_target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    shutil.copytree(source / "host-clients/status", client_target)
    curator_target = matrix_curator_client_root(state, peer_id)
    curator_target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    shutil.copytree(source / "host-clients/curator", curator_target)
    origin = json.loads((target / "runtime.json").read_bytes())["local_origin"]
    registry = Registry(state)
    registry.register(body_ref=origin["body_ref"], embodiment_id=peer_id)
    registry.start(
        peer_id,
        incarnation_id=origin["incarnation_id"],
        started_at_ms=now_ms,
    )

    application = distributed_rebirth.apply_peer_rollout(state, rollout, peer_id)
    assert application["state"] == "restart-required"
    record = OperationJournal(state).latest_for_target(
        f"distributed-rebirth:{rollout['rollout_id']}:{peer_id}"
    )
    assert record is not None
    assert record["state"] == "runtime-applied"
    with pytest.raises(
        distributed_rebirth.DistributedRebirthError, match="status_rejected"
    ):
        distributed_rebirth.acknowledge_peer_rollout(state, rollout, peer_id)

    process = _spawn_matrix_host(state, peer_id, fixture["peer_passwords"][peer_id])
    try:
        acknowledgement = distributed_rebirth.acknowledge_peer_rollout(
            state, rollout, peer_id
        )
        assert acknowledgement["state"] == "completed"
        assert acknowledgement["incarnation_id"] == origin["incarnation_id"]
        assert (
            acknowledgement["successor_manifest_hash"]
            == rollout["successor_manifest_hash"]
        )
        assert (
            distributed_rebirth.acknowledge_peer_rollout(state, rollout, peer_id)
            == acknowledgement
        )
        assert (
            distributed_rebirth.apply_peer_rollout(state, rollout, peer_id)["state"]
            == "already-acknowledged"
        )
        assert (
            sum(
                event["action"] == "distributed-rebirth-peer-ack"
                for event in audit.read_events(state)
            )
            == 1
        )
    finally:
        _stdout, stderr = _stop_rebirth_host(process)
        assert process.returncode == 0, stderr


def test_native_peer_rollout_keeps_original_root_and_authenticates_exact_process(short_tmp_path):
    import select

    fixture, state, _values = _install(short_tmp_path, ceremony_now_ms=time.time_ns() // 1_000_000)
    rollout = distributed_rebirth.create_rollout_bundle(fixture["package"])
    peer_id = min(fixture["peers"])
    root = fixture["peers"][peer_id]
    assert root != matrix_root(state, peer_id)
    before = (root / "runtime.json").read_bytes()
    password = fixture["peer_passwords"][peer_id]

    def start_native():
        password_read, password_write = os.pipe()
        ready_read, ready_write = os.pipe()
        process = subprocess.Popen([
            sys.executable, "-B", "-m", "daimon_matrix.daemon",
            "--state-root", str(root), "--password-fd", str(password_read),
            "--ready-fd", str(ready_write), "--closed-visibility",
        ], pass_fds=(password_read, ready_write), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        os.close(password_read)
        os.close(ready_write)
        os.write(password_write, password)
        os.close(password_write)
        try:
            assert select.select([ready_read], [], [], 10)[0], 'Native readiness timed out'
            ready = os.read(ready_read, 64)
            if ready != b'READY\n':
                _, error = process.communicate(timeout=10)
                raise AssertionError(error)
            return process
        except BaseException:
            if process.poll() is None:
                process.terminate()
                process.communicate(timeout=10)
            raise
        finally:
            os.close(ready_read)

    process = start_native()
    try:
        with pytest.raises(distributed_rebirth.DistributedRebirthError, match='native_writer_busy'):
            distributed_rebirth.apply_peer_rollout(state, rollout, peer_id, runtime_root=root)
        assert (root / "runtime.json").read_bytes() == before
    finally:
        _stop_rebirth_host(process)
    result = distributed_rebirth.apply_peer_rollout(state, rollout, peer_id, runtime_root=root)
    assert result['state'] == 'restart-required'
    assert not matrix_root(state, peer_id).exists()
    record = OperationJournal(state).latest_for_target(
        f"distributed-rebirth:{rollout['rollout_id']}:{peer_id}")
    assert record['intent']['native_runtime_root'] == str(root)
    assert distributed_rebirth.apply_peer_rollout(state, rollout, peer_id, runtime_root=root) == result
    process = start_native()
    try:
        acknowledged = distributed_rebirth.acknowledge_peer_rollout(state, rollout, peer_id, runtime_root=root)
        assert acknowledged['state'] == 'completed'
        observed = OperationJournal(state).get(record['operation_id'])['logical_observation']['native_receiving']
        assert observed['process']['pid'] == process.pid
        assert observed['harness_lifecycle_claimed'] is False
        assert distributed_rebirth.acknowledge_peer_rollout(state, rollout, peer_id) == acknowledged
        with pytest.raises(distributed_rebirth.DistributedRebirthError, match='native_root_rejected'):
            distributed_rebirth.acknowledge_peer_rollout(state, rollout, peer_id,
                runtime_root=fixture['package']/"runtime")
    finally:
        _stop_rebirth_host(process)


def test_recorded_admission_survives_a_compatible_contract_advance(
    short_tmp_path, monkeypatch
):
    now_ms = time.time_ns() // 1_000_000
    fixture = _ceremony(short_tmp_path, now_ms=now_ms, provision_visibility=False)
    rollout = distributed_rebirth.create_rollout_bundle(fixture["package"])
    state = short_tmp_path / "target-cluster-state"
    state.mkdir(mode=0o700)
    distributed_rebirth.install_distributed_target(
        state, fixture["package"], rollout, idempotency_key=str(uuid.uuid4())
    )
    incarnations = {
        item["embodiment_id"]: item["incarnation_id"]
        for item in rollout["activation"]["body"]["successor_manifest"]["embodiments"]
    }
    acknowledgements = [
        {
            "schema": distributed_rebirth.ACK_SCHEMA,
            "rollout_id": rollout["rollout_id"],
            "embodiment_id": embodiment_id,
            "incarnation_id": incarnations[embodiment_id],
            "successor_manifest_hash": rollout["successor_manifest_hash"],
            "runtime_sha256": hashlib.sha256(embodiment_id.encode()).hexdigest(),
            "operation_id": str(uuid.uuid4()),
            "audit_event_id": str(uuid.uuid4()),
            "state": "completed",
        }
        for embodiment_id in rollout["participant_embodiment_ids"]
    ]
    admission = distributed_rebirth.record_target_admission(
        state, rollout, acknowledgements
    )
    gate = (
        rollout["rollout_id"],
        rollout["participant_embodiment_ids"],
        rollout["successor_manifest_hash"],
    )
    admitted_under = rollout["matrix_contract_commit"]
    newer = "f" * 40
    monkeypatch.setattr(distributed_rebirth, "MATRIX_CONTRACT_COMMIT", newer)
    monkeypatch.setattr(
        distributed_rebirth,
        "_MATRIX_CONTRACT_COMPATIBLE_COMMITS",
        frozenset((newer, admitted_under)),
    )
    # The recorded admission still opens the start gate on the newer release.
    assert distributed_rebirth.require_target_admission(state, *gate) == admission
    # A new rollout must still carry this release's contract commit.
    with pytest.raises(
        distributed_rebirth.DistributedRebirthError, match="rollout_rejected"
    ):
        distributed_rebirth.validate_rollout(rollout)
    with pytest.raises(
        distributed_rebirth.DistributedRebirthError, match="rollout_rejected"
    ):
        distributed_rebirth.record_target_admission(state, rollout, acknowledgements)
    # Once the admitted commit leaves the compatible set the gate stays closed.
    monkeypatch.setattr(
        distributed_rebirth, "_MATRIX_CONTRACT_COMPATIBLE_COMMITS", frozenset((newer,))
    )
    with pytest.raises(
        distributed_rebirth.DistributedRebirthError, match="rollout_rejected"
    ):
        distributed_rebirth.require_target_admission(state, *gate)


def test_an_enrollment_that_no_predecessor_holds_says_so_and_keeps_the_rollout(short_tmp_path, capsys):
    fixture = _ceremony(short_tmp_path, now_ms=time.time_ns() // 1_000_000,
                        provision_visibility=False)
    rollout = distributed_rebirth.create_rollout_bundle(fixture["package"])
    state = short_tmp_path / "target-cluster-state"
    state.mkdir(mode=0o700)
    body = distributed_rebirth.install_distributed_target(
        state, fixture["package"], rollout, idempotency_key=str(uuid.uuid4()))["embodiment_id"]
    output = short_tmp_path / "ROLLOUT.json"
    signed = short_tmp_path / "SIGNED.json"
    signed.write_bytes(distributed_rebirth.canonical_bytes(rollout))
    signed.chmod(0o600)
    names = [x for item in rollout["participant_embodiment_ids"] for x in ("--unconfirmed", item)]
    assert cli.run(["--state-dir", str(state), "rebirth-target-admit", "--rollout", str(signed), *names, "--json"]) == 0
    said = capsys.readouterr()  # The notice does not touch the admission that is kept.
    assert "awaiting-distribution" in said.err and json.loads(said.out)["acknowledgements"] == []
    assert distributed_rebirth.target_confirmations(state, body)["awaiting_distribution"] is True
    command = ["--state-dir", str(state), "rebirth-target-confirmations",
               "--embodiment-id", body, "--rollout-output", str(output)]
    assert cli.run(command) == 0
    assert "awaiting-distribution" in capsys.readouterr().out
    assert cli.run(command) == 0  # the same file is kept
    # A predecessor's host applies that very file, untouched, by its name.
    participant = rollout["participant_embodiment_ids"][0]
    peer = short_tmp_path / "peer-cluster-state"
    root = matrix_root(peer, participant)
    root.parent.mkdir(parents=True, mode=0o700)
    peer.chmod(0o700)
    shutil.copytree(fixture["peers"][participant], root)
    client = matrix_client_root(peer, participant)
    client.parent.mkdir(parents=True, mode=0o700)
    shutil.copytree(root / "host-clients/status", client)
    capsys.readouterr()
    assert cli.run(["--state-dir", str(peer), "rebirth-peer-apply", "--rollout", str(output),
                    "--embodiment-id", participant, "--json"]) == 0, capsys.readouterr()
    assert json.loads(capsys.readouterr().out)["state"] == "restart-required"
    output.unlink()
    output.write_text("{}")
    output.chmod(0o600)
    assert cli.run(command) != 0
    assert output.read_text() == "{}"


def test_an_enrollment_admits_with_named_absent_participants(short_tmp_path, capsys):
    fixture = _ceremony(short_tmp_path, now_ms=time.time_ns() // 1_000_000,
                        provision_visibility=False)
    rollout = distributed_rebirth.create_rollout_bundle(fixture["package"])
    state = short_tmp_path / "target-cluster-state"
    state.mkdir(mode=0o700)
    installed = distributed_rebirth.install_distributed_target(
        state, fixture["package"], rollout, idempotency_key=str(uuid.uuid4()))
    present, absent = rollout["participant_embodiment_ids"]
    incarnations = {
        item["embodiment_id"]: item["incarnation_id"]
        for item in rollout["activation"]["body"]["successor_manifest"]["embodiments"]
    }
    ack = {
        "schema": distributed_rebirth.ACK_SCHEMA,
        "rollout_id": rollout["rollout_id"],
        "embodiment_id": present,
        "incarnation_id": incarnations[present],
        "successor_manifest_hash": rollout["successor_manifest_hash"],
        "runtime_sha256": "0" * 64,
        "operation_id": str(uuid.uuid4()),
        "audit_event_id": str(uuid.uuid4()),
        "state": "completed",
    }
    # Nobody is left out in silence, and only participants can be named.
    for unconfirmed in ([], [present], [absent, absent], ["embodiment:nobody"]):
        with pytest.raises(distributed_rebirth.DistributedRebirthError,
                           match="ack_set_incomplete"):
            distributed_rebirth.record_target_admission(
                state, rollout, [ack], unconfirmed=unconfirmed)
    # The holders' signatures are verified here: nobody absent did it.
    runtime = matrix_root(state, installed["embodiment_id"]) / "runtime.json"
    good = runtime.read_bytes()
    forged = json.loads(good)
    forged["authority_history"][-1]["successor"]["signatures"][0]["value"] = "A" * 86
    runtime.write_text(json.dumps(forged, sort_keys=True, separators=(",", ":")))
    with pytest.raises(distributed_rebirth.DistributedRebirthError,
                       match="enrollment_signatures_rejected"):
        distributed_rebirth.record_target_admission(
            state, rollout, [ack], unconfirmed=[absent])
    runtime.write_bytes(good)
    altered = json.loads(json.dumps(rollout))
    altered["activation"]["body"]["transition"]["signatures"][0]["value"] = "A" * 86
    altered["rollout_id"] = distributed_rebirth._content_id(
        distributed_rebirth._without_rollout_id(altered))
    with pytest.raises(distributed_rebirth.DistributedRebirthError,
                       match="enrollment_signatures_rejected"):
        distributed_rebirth.record_target_admission(
            state, altered, [], unconfirmed=[present, absent])

    paths = [short_tmp_path / name for name in ("rollout.json", "ack.json")]
    for path, value in zip(paths, (rollout, ack), strict=True):
        path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")))
        path.chmod(0o600)
    assert cli.run(["--state-dir", str(state), "rebirth-target-admit", "--rollout",
                    str(paths[0]), "--ack", str(paths[1]), "--unconfirmed", absent,
                    "--json"]) == 0
    admission = json.loads(capsys.readouterr().out)
    assert admission["schema"] == distributed_rebirth.PARTIAL_ADMISSION_SCHEMA
    assert admission["unconfirmed"] == [absent]
    gate = (rollout["rollout_id"], rollout["participant_embodiment_ids"],
            rollout["successor_manifest_hash"])
    assert distributed_rebirth.require_target_admission(state, *gate) == admission
    assert cli.run(["--state-dir", str(state), "rebirth-target-confirmations",
                    "--embodiment-id", installed["embodiment_id"], "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["unconfirmed"] == [absent]
    assert {row["embodiment_id"]: row["state"] for row in shown["participants"]} == {
        present: "acknowledged", absent: "unconfirmed"}
    assert shown["awaiting_distribution"] is False

    # Dropping the name from the record closes the gate again.
    record = distributed_rebirth._admission_path(state, rollout["rollout_id"])
    hidden = json.loads(record.read_bytes())
    hidden["unconfirmed"] = []
    record.write_text(json.dumps(hidden, sort_keys=True, separators=(",", ":")))
    with pytest.raises(distributed_rebirth.DistributedRebirthError,
                       match="admission_rejected"):
        distributed_rebirth.require_target_admission(state, *gate)


def test_distributed_target_cannot_start_before_exact_all_peer_admission(
    short_tmp_path,
):
    now_ms = time.time_ns() // 1_000_000
    fixture = _ceremony(short_tmp_path, now_ms=now_ms, provision_visibility=False)
    rollout = distributed_rebirth.create_rollout_bundle(fixture["package"])
    state = short_tmp_path / "target-cluster-state"
    state.mkdir(mode=0o700)
    installed = distributed_rebirth.install_distributed_target(
        state,
        fixture["package"],
        rollout,
        idempotency_key=str(uuid.uuid4()),
    )
    assert installed["state"] == "installed-stopped"
    assert installed["admission_required"] is True
    assert installed["peer_bundle_sha256"] == {}
    with pytest.raises(rebirth_host.RebirthHostError, match="admission_missing"):
        rebirth_host.launch_rebirth_host(
            state,
            installed["embodiment_id"],
            _descriptor(fixture["password"]),
        )
    assert Registry(state).status(installed["embodiment_id"])["status"] == "stopped"

    incarnations = {
        item["embodiment_id"]: item["incarnation_id"]
        for item in rollout["activation"]["body"]["successor_manifest"]["embodiments"]
    }
    acknowledgements = [
        {
            "schema": distributed_rebirth.ACK_SCHEMA,
            "rollout_id": rollout["rollout_id"],
            "embodiment_id": embodiment_id,
            "incarnation_id": incarnations[embodiment_id],
            "successor_manifest_hash": rollout["successor_manifest_hash"],
            "runtime_sha256": hashlib.sha256(embodiment_id.encode()).hexdigest(),
            "operation_id": str(uuid.uuid4()),
            "audit_event_id": str(uuid.uuid4()),
            "state": "completed",
        }
        for embodiment_id in rollout["participant_embodiment_ids"]
    ]
    with pytest.raises(
        distributed_rebirth.DistributedRebirthError, match="ack_set_incomplete"
    ):
        distributed_rebirth.record_target_admission(
            state, rollout, acknowledgements[:-1]
        )
    admission = distributed_rebirth.record_target_admission(
        state, rollout, acknowledgements
    )
    _ensure_production_fences(state, installed["embodiment_id"])
    assert (
        distributed_rebirth.record_target_admission(
            state, rollout, [*acknowledgements, acknowledgements[0]]
        )
        == admission
    )

    with pytest.raises(rebirth_host.RebirthHostError, match="visibility_provision_refused"):
        rebirth_host.launch_rebirth_host(
            state,
            installed["embodiment_id"],
            _descriptor(b"incorrect-target-password"),
        )
    assert Registry(state).status(installed["embodiment_id"])["status"] == "stopped"
    start_target = f"rebirth-start:{installed['embodiment_id']}:{installed['activation_id']}"
    pending = OperationJournal(state).latest_for_target(start_target)
    assert pending["state"] == "runtime-dispatching"

    process, result = rebirth_host.launch_rebirth_host(
        state,
        installed["embodiment_id"],
        _descriptor(fixture["password"]),
    )
    try:
        assert result["state"] == "running-ready"
        completed = OperationJournal(state).latest_for_target(start_target)
        assert completed["state"] == "completed"
        assert completed["operation_id"] == pending["operation_id"]
        assert result["active_embodiment_ids"] == sorted(
            [
                *rollout["participant_embodiment_ids"],
                installed["embodiment_id"],
            ]
        )
    finally:
        _stdout, stderr = _stop_rebirth_host(process)
        assert process.returncode == 0, stderr
