"""Adversarial acceptance tests for the production resource-fence backend."""

from __future__ import annotations

from contextlib import closing

import json
import multiprocessing
import os
import sqlite3
import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from clusterctl.embodiments import Registry
from clusterctl.fences import (
    Ed25519Signer,
    FakeSigner,
    FenceConflict,
    FenceError,
    InvalidSignature,
    ResourceFenceStore,
)
from clusterctl.production_fences import (
    create_holder_authorization,
    create_holder_enrollment,
    ed25519_fingerprint,
)

BODY = "cluster:being:compaii"
BEING = "dm:being:test"
EMBODIMENT = "embodiment:11111111-1111-4111-8111-111111111111"
INCARNATION = "incarnation:22222222-2222-4222-8222-222222222222"
RESOURCE = "volume:compaii-state"
OWNER_KEY_ID = "cluster-fence-2026-08"
HOLDER_KEY_ID = "embodiment-key-2026-08"
NOW_MS = 1_800_000_000_001


class MutableClock:
    def __init__(self, value: int = NOW_MS):
        self.value = value

    def __call__(self) -> int:
        return self.value


def _key(path: Path, key_id: str) -> Ed25519Signer:
    private = Ed25519PrivateKey.generate()
    path.write_bytes(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    return Ed25519Signer(path, key_id)


@pytest.fixture()
def keys(tmp_path):
    return (
        _key(tmp_path / "owner.pem", OWNER_KEY_ID),
        _key(tmp_path / "holder.pem", HOLDER_KEY_ID),
    )


def _store(tmp_path: Path, owner: Ed25519Signer, **kwargs) -> ResourceFenceStore:
    kwargs.setdefault("clock", MutableClock())
    kwargs.setdefault("holder_registrars", {owner.key_id: owner.public_key})
    return ResourceFenceStore.production(
        tmp_path / "state", signer=owner, key_id=owner.key_id, **kwargs
    )


def _admit(
    store: ResourceFenceStore,
    owner: Ed25519Signer,
    holder: Ed25519Signer,
    *,
    issued_ms: int = NOW_MS - 1,
    body_ref: str = BODY,
    embodiment_id: str = EMBODIMENT,
    incarnation_id: str = INCARNATION,
) -> dict:
    enrollment = create_holder_enrollment(
        owner,
        holder_key_id=holder.key_id,
        holder_pubkey=holder.public_key,
        being_ref=BEING,
        body_ref=body_ref,
        embodiment_id=embodiment_id,
        incarnation_id=incarnation_id,
        activation_id="dm:activation:test",
        credential_id="dm:credential:test",
        manifest_hash="sha256:" + "a" * 64,
        issued_ms=issued_ms,
        ttl_s=60,
        nonce=f"enroll:{holder.key_id}:{incarnation_id}",
    )
    return store.admit_holder(enrollment)


def _authorization(
    holder: Ed25519Signer,
    *,
    operation: str,
    position: dict,
    resource_ref: str = RESOURCE,
    body_ref: str = BODY,
    embodiment_id: str = EMBODIMENT,
    incarnation_id: str = INCARNATION,
    issued_ms: int = 1_800_000_000_000,
    fence_ttl_s: int | None = None,
) -> dict:
    if fence_ttl_s is None and operation == "acquire":
        fence_ttl_s = 3600
    elif fence_ttl_s is None and operation == "renew":
        fence_ttl_s = 120
    return create_holder_authorization(
        holder,
        operation=operation,
        body_ref=body_ref,
        embodiment_id=embodiment_id,
        incarnation_id=incarnation_id,
        resource_ref=resource_ref,
        expected_epoch=position["epoch"],
        expected_proof=position["proof"],
        expected_current=position["current"],
        fence_ttl_s=fence_ttl_s,
        issued_ms=issued_ms,
        ttl_s=60,
        nonce=f"{operation}:{resource_ref}:{position['epoch']}",
    )


def _acquire(
    store: ResourceFenceStore,
    owner: Ed25519Signer,
    holder: Ed25519Signer,
    *,
    resource_ref: str = RESOURCE,
    observed_at_ms: int = 1_800_000_000_001,
    ttl_s: int = 120,
) -> dict:
    _admit(store, owner, holder)
    position = store.position(resource_ref)
    authorization = _authorization(
        holder,
        operation="acquire",
        position=position,
        resource_ref=resource_ref,
        issued_ms=observed_at_ms - 1,
        fence_ttl_s=ttl_s,
    )
    return store.acquire(
        resource_ref,
        holder.public_key,
        ed25519_fingerprint(holder.public_key),
        ttl_s=ttl_s,
        holder_embodiment_id=EMBODIMENT,
        body_ref=BODY,
        holder_incarnation_id=INCARNATION,
        holder_key_id=holder.key_id,
        expected_epoch=position["epoch"],
        expected_proof=position["proof"],
        authorization=authorization,
    )


def _race_worker(
    state_dir: str,
    owner_path: str,
    holder_path: str,
    resource_ref: str,
    authorization: dict,
    queue,
) -> None:
    try:
        owner = Ed25519Signer(owner_path, OWNER_KEY_ID)
        holder = Ed25519Signer(holder_path, HOLDER_KEY_ID)
        store = ResourceFenceStore.production(
            state_dir,
            signer=owner,
            key_id=OWNER_KEY_ID,
            clock=MutableClock(),
            holder_registrars={owner.key_id: owner.public_key},
        )
        _admit(store, owner, holder)
        store.acquire(
            resource_ref,
            holder.public_key,
            ed25519_fingerprint(holder.public_key),
            holder_embodiment_id=EMBODIMENT,
            body_ref=BODY,
            holder_incarnation_id=INCARNATION,
            holder_key_id=HOLDER_KEY_ID,
            expected_epoch=-1,
            expected_proof=None,
            authorization=authorization,
        )
        queue.put("won")
    except FenceConflict:
        queue.put("conflict")
    except Exception as exc:  # pragma: no cover - diagnostic for child failures
        queue.put(f"error:{type(exc).__name__}:{exc}")


def _kill_worker(
    state_dir: str,
    owner_path: str,
    holder_path: str,
    authorization: dict,
    boundary: str,
) -> None:
    owner = Ed25519Signer(owner_path, OWNER_KEY_ID)
    holder = Ed25519Signer(holder_path, HOLDER_KEY_ID)

    def kill(observed: str) -> None:
        if observed == boundary:
            os._exit(71)

    store = ResourceFenceStore.production(
        state_dir,
        signer=owner,
        key_id=OWNER_KEY_ID,
        fault_hook=kill,
        clock=MutableClock(),
        holder_registrars={owner.key_id: owner.public_key},
    )
    store.acquire(
        RESOURCE,
        holder.public_key,
        ed25519_fingerprint(holder.public_key),
        holder_embodiment_id=EMBODIMENT,
        body_ref=BODY,
        holder_incarnation_id=INCARNATION,
        holder_key_id=HOLDER_KEY_ID,
        expected_epoch=-1,
        expected_proof=None,
        authorization=authorization,
    )


def _renew_release_worker(
    state_dir: str,
    owner_path: str,
    operation: str,
    authorization: dict,
    expected_epoch: int,
    expected_proof: str,
    queue,
) -> None:
    try:
        owner = Ed25519Signer(owner_path, OWNER_KEY_ID)
        store = ResourceFenceStore.production(
            state_dir,
            signer=owner,
            key_id=OWNER_KEY_ID,
            clock=MutableClock(NOW_MS + 9),
            holder_registrars={owner.key_id: owner.public_key},
        )
        kwargs = {
            "expected_epoch": expected_epoch,
            "expected_proof": expected_proof,
            "authorization": authorization,
        }
        if operation == "renew":
            store.renew(RESOURCE, **kwargs)
        else:
            store.release(RESOURCE, **kwargs)
        queue.put(operation)
    except FenceConflict:
        queue.put("conflict")
    except Exception as exc:  # pragma: no cover - diagnostic for child failures
        queue.put(f"error:{type(exc).__name__}:{exc}")


def test_production_refuses_synthetic_and_non_owner_key(tmp_path):
    with pytest.raises(FenceError, match="synthetic signer"):
        ResourceFenceStore(tmp_path, FakeSigner(), key_id="fake")
    with pytest.raises(FenceError, match="unavailable"):
        ResourceFenceStore.production_verifier(tmp_path / "missing")
    path = tmp_path / "open.pem"
    signer = _key(path, OWNER_KEY_ID)
    path.chmod(0o644)
    with pytest.raises(FenceError, match="owner-only"):
        Ed25519Signer(path, signer.key_id)
    real = tmp_path / "real.pem"
    _key(real, "real-key")
    alias = tmp_path / "alias.pem"
    alias.symlink_to(real)
    with pytest.raises(FenceError, match="symlink"):
        Ed25519Signer(alias, "real-key")


def test_production_refuses_open_or_symlinked_database_roots(tmp_path, keys):
    owner, _holder = keys
    open_root = tmp_path / "open-state"
    open_root.mkdir(mode=0o755)
    open_root.chmod(0o755)
    with pytest.raises(FenceError, match="owner-only"):
        ResourceFenceStore.production(open_root, signer=owner, key_id=owner.key_id)

    actual = tmp_path / "actual-state"
    actual.mkdir(mode=0o700)
    linked = tmp_path / "linked-state"
    linked.symlink_to(actual, target_is_directory=True)
    with pytest.raises(FenceError, match="owner-only"):
        ResourceFenceStore.production(linked, signer=owner, key_id=owner.key_id)


def test_registrar_config_is_exact_and_revocation_has_cas_high_water(tmp_path, keys):
    owner, _holder = keys
    store = _store(tmp_path, owner)
    position = store.holder_registrar_position()
    assert position["generation"] == 1
    assert position["registrars"] == [
        {
            "key_id": owner.key_id,
            "public_key": owner.public_key,
            "state": "active",
        }
    ]
    with pytest.raises(FenceError, match="configuration mismatch"):
        ResourceFenceStore.production(
            tmp_path / "state",
            signer=owner,
            key_id=owner.key_id,
            clock=MutableClock(),
            holder_registrars={},
        )
    successor = _key(tmp_path / "registrar-successor.pem", "registrar-successor")
    transitioned = store.transition_holder_registrars(
        {
            owner.key_id: owner.public_key,
            successor.key_id: successor.public_key,
        },
        expected_generation=position["generation"],
    )
    assert transitioned["generation"] == 2
    with pytest.raises(FenceConflict, match="generation"):
        store.revoke_holder_registrar(owner.key_id, expected_generation=1)
    revoked = store.revoke_holder_registrar(owner.key_id, expected_generation=2)
    assert revoked["generation"] == 3
    reopened = ResourceFenceStore.production(
        tmp_path / "state",
        signer=owner,
        key_id=owner.key_id,
        clock=MutableClock(),
        holder_registrars={successor.key_id: successor.public_key},
    )
    assert reopened.holder_registrar_position()["generation"] == 3


def test_signed_acquire_is_exact_and_matrix_verifier_compatible(tmp_path, keys):
    pytest.importorskip("daimon_matrix")
    from clusterctl.matrix_host import MatrixHostAdapter

    owner, holder = keys
    store = _store(tmp_path, owner)
    held = _acquire(store, owner, holder)
    registry = Registry(tmp_path / "state")
    registry.register(body_ref=BODY, embodiment_id=EMBODIMENT)
    registry.start(
        EMBODIMENT,
        incarnation_id=INCARNATION,
        started_at_ms=held["created_ms"] - 1,
    )
    adapter = MatrixHostAdapter(
        tmp_path / "state",
        EMBODIMENT,
        fence_store=store,
        clock=lambda: held["created_ms"] + 1,
    )
    evidence = adapter.fence_evidence(RESOURCE)
    assert evidence is not None
    assert adapter.verify_fence(evidence, held["created_ms"] + 1)["current"] is True
    assert held["body_ref"] == BODY
    assert held["schema"] == "resource-fence/v2"
    assert held["holder_incarnation_id"] == INCARNATION
    assert held["signing_key_id"] == OWNER_KEY_ID
    assert held["signature"].startswith("ED25519:")
    assert (
        stat.S_IMODE((tmp_path / "state" / "resource-fences.sqlite3").stat().st_mode)
        == 0o600
    )
    support = store.support_status()
    assert support["production_ready"] is True
    assert support["interprocess_cas"] is True
    assert "path" not in json.dumps(support)

    verifier = ResourceFenceStore.production_verifier(tmp_path / "state")
    assert verifier.verify_current(RESOURCE, at_ms=held["created_ms"] + 1) == held
    verifier_support = verifier.support_status()
    assert verifier_support["verifier_ready"] is True
    assert verifier_support["signer_ready"] is False
    with pytest.raises(FenceError, match="verifier-only"):
        verifier.acquire(
            "volume:forbidden",
            holder.public_key,
            ed25519_fingerprint(holder.public_key),
            holder_embodiment_id=EMBODIMENT,
            body_ref=BODY,
            holder_incarnation_id=INCARNATION,
            holder_key_id=holder.key_id,
            expected_epoch=-1,
            expected_proof=None,
            authorization={},
        )


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("body_ref", "cluster:being:other"),
        ("embodiment_id", "embodiment:other"),
        ("incarnation_id", "incarnation:other"),
        ("resource_ref", "volume:other"),
        ("holder_key_id", "wrong-key"),
        ("operation", "renew"),
        ("expected_epoch", 8),
        ("expected_proof", "cluster:fence-proof:v1:wrong"),
        ("expected_current", True),
        ("fence_ttl_s", 1),
    ],
)
def test_wrong_authorization_binding_fails_closed(tmp_path, keys, field, replacement):
    owner, holder = keys
    store = _store(tmp_path, owner)
    position = store.position(RESOURCE)
    authorization = _authorization(holder, operation="acquire", position=position)
    authorization[field] = replacement
    authorization["signature"] = holder.sign(
        json.dumps(
            {key: value for key, value in authorization.items() if key != "signature"},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    )
    with pytest.raises(InvalidSignature, match="binding"):
        store.acquire(
            RESOURCE,
            holder.public_key,
            ed25519_fingerprint(holder.public_key),
            holder_embodiment_id=EMBODIMENT,
            body_ref=BODY,
            holder_incarnation_id=INCARNATION,
            holder_key_id=HOLDER_KEY_ID,
            expected_epoch=-1,
            expected_proof=None,
            authorization=authorization,
        )


def test_holder_enrollment_is_explicit_root_bound_and_not_tofu(tmp_path, keys):
    owner, holder = keys
    store = _store(tmp_path, owner)
    position = store.position(RESOURCE)
    authorization = _authorization(holder, operation="acquire", position=position)
    with pytest.raises(InvalidSignature, match="unknown"):
        store.acquire(
            RESOURCE,
            holder.public_key,
            ed25519_fingerprint(holder.public_key),
            holder_embodiment_id=EMBODIMENT,
            body_ref=BODY,
            holder_incarnation_id=INCARNATION,
            holder_key_id=holder.key_id,
            expected_epoch=-1,
            expected_proof=None,
            authorization=authorization,
        )

    attacker = _key(tmp_path / "attacker.pem", "attacker-key")
    forged = create_holder_enrollment(
        attacker,
        holder_key_id=attacker.key_id,
        holder_pubkey=attacker.public_key,
        being_ref="dm:being:invented",
        body_ref="cluster:invented",
        embodiment_id="embodiment:invented",
        incarnation_id="incarnation:invented",
        activation_id="dm:activation:invented",
        credential_id="dm:credential:invented",
        manifest_hash="sha256:" + "b" * 64,
        issued_ms=NOW_MS - 1,
        nonce="attacker-self-enrollment",
    )
    with pytest.raises(InvalidSignature, match="registrar"):
        store.admit_holder(forged)

    enrollment = create_holder_enrollment(
        owner,
        holder_key_id=holder.key_id,
        holder_pubkey=holder.public_key,
        being_ref=BEING,
        body_ref=BODY,
        embodiment_id=EMBODIMENT,
        incarnation_id=INCARNATION,
        activation_id="dm:activation:test",
        credential_id="dm:credential:test",
        manifest_hash="sha256:" + "a" * 64,
        issued_ms=NOW_MS - 1,
        nonce=f"enroll:{holder.key_id}:{INCARNATION}",
    )
    assert store.admit_holder(enrollment)["idempotent"] is False
    assert store.admit_holder(enrollment)["idempotent"] is True
    conflict = {**enrollment, "activation_id": "dm:activation:substituted"}
    conflict["signature"] = owner.sign(
        json.dumps(
            {key: value for key, value in conflict.items() if key != "signature"},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    )
    with pytest.raises(FenceConflict, match="conflicts"):
        store.admit_holder(conflict)


def test_mutation_time_is_authority_owned_bounded_and_rollback_safe(tmp_path, keys):
    owner, holder = keys
    clock = MutableClock()
    store = _store(tmp_path, owner, clock=clock)
    held = _acquire(store, owner, holder, ttl_s=1)
    position = store.position(RESOURCE)

    future = _authorization(
        holder,
        operation="renew",
        position=position,
        issued_ms=NOW_MS + 100_000,
        fence_ttl_s=1,
    )
    with pytest.raises(InvalidSignature, match="time"):
        store.renew(
            RESOURCE,
            expected_epoch=position["epoch"],
            expected_proof=position["proof"],
            authorization=future,
        )
    with pytest.raises(TypeError, match="observed_at_ms"):
        store.renew(
            RESOURCE,
            expected_epoch=position["epoch"],
            expected_proof=position["proof"],
            authorization=future,
            observed_at_ms=NOW_MS + 100_000,
        )
    with pytest.raises(FenceError, match="out of bounds"):
        create_holder_authorization(
            holder,
            operation="renew",
            body_ref=BODY,
            embodiment_id=EMBODIMENT,
            incarnation_id=INCARNATION,
            resource_ref=RESOURCE,
            expected_epoch=position["epoch"],
            expected_proof=position["proof"],
            expected_current=position["current"],
            fence_ttl_s=1,
            issued_ms=NOW_MS,
            ttl_s=301,
            nonce="overlong",
        )
    with pytest.raises(FenceError, match="out of bounds"):
        store.acquire(
            "volume:overlong",
            holder.public_key,
            ed25519_fingerprint(holder.public_key),
            ttl_s=3601,
            holder_embodiment_id=EMBODIMENT,
            body_ref=BODY,
            holder_incarnation_id=INCARNATION,
            holder_key_id=holder.key_id,
            expected_epoch=-1,
            expected_proof=None,
            authorization={},
        )

    clock.value = held["created_ms"] - 1
    valid = _authorization(
        holder,
        operation="renew",
        position=position,
        issued_ms=held["created_ms"] - 1,
        fence_ttl_s=1,
    )
    with pytest.raises(FenceError, match="rolled back"):
        store.renew(
            RESOURCE,
            expected_epoch=position["epoch"],
            expected_proof=position["proof"],
            authorization=valid,
        )
    clock.value = held["created_ms"] + 1_000
    with pytest.raises(FenceConflict, match="expired"):
        store.renew(
            RESOURCE,
            expected_epoch=position["epoch"],
            expected_proof=position["proof"],
            authorization=valid,
        )


def test_signature_fingerprint_future_expiry_and_revocation_fail_closed(tmp_path, keys):
    owner, holder = keys
    store = _store(tmp_path, owner)
    position = store.position(RESOURCE)
    future = _authorization(
        holder,
        operation="acquire",
        position=position,
        issued_ms=1_800_000_100_000,
    )
    with pytest.raises(InvalidSignature, match="time"):
        store.acquire(
            RESOURCE,
            holder.public_key,
            ed25519_fingerprint(holder.public_key),
            holder_embodiment_id=EMBODIMENT,
            body_ref=BODY,
            holder_incarnation_id=INCARNATION,
            holder_key_id=HOLDER_KEY_ID,
            expected_epoch=-1,
            expected_proof=None,
            authorization=future,
        )
    valid = _authorization(holder, operation="acquire", position=position)
    with pytest.raises(InvalidSignature, match="fingerprint"):
        store.acquire(
            RESOURCE,
            holder.public_key,
            "SHA256:wrong",
            holder_embodiment_id=EMBODIMENT,
            body_ref=BODY,
            holder_incarnation_id=INCARNATION,
            holder_key_id=HOLDER_KEY_ID,
            expected_epoch=-1,
            expected_proof=None,
            authorization=valid,
        )
    authorization = _authorization(holder, operation="acquire", position=position)
    authorization["signature"] = "ED25519:" + "A" * 88
    with pytest.raises(InvalidSignature, match="signature"):
        store.acquire(
            RESOURCE,
            holder.public_key,
            ed25519_fingerprint(holder.public_key),
            holder_embodiment_id=EMBODIMENT,
            body_ref=BODY,
            holder_incarnation_id=INCARNATION,
            holder_key_id=HOLDER_KEY_ID,
            expected_epoch=-1,
            expected_proof=None,
            authorization=authorization,
        )
    held = _acquire(store, owner, holder, ttl_s=1)
    with pytest.raises(FenceError, match="precedes"):
        store.verify_current(RESOURCE, at_ms=held["created_ms"] - 1)
    assert store.verify_current(RESOURCE, at_ms=held["created_ms"] + 1_000) is None
    store.revoke_holder_key(HOLDER_KEY_ID)
    assert store.verify_current(RESOURCE, at_ms=held["created_ms"] + 1) is None
    assert store.position(RESOURCE)["epoch"] == 1


def test_renew_release_and_reacquire_keep_one_monotonic_position(tmp_path, keys):
    owner, holder = keys
    store = _store(tmp_path, owner)
    held = _acquire(store, owner, holder)
    first_position = store.position(RESOURCE)
    renew_auth = _authorization(
        holder,
        operation="renew",
        position=first_position,
        issued_ms=held["created_ms"] + 1,
    )
    renewed = store.renew(
        RESOURCE,
        expected_epoch=first_position["epoch"],
        expected_proof=first_position["proof"],
        authorization=renew_auth,
    )
    assert renewed is not None and renewed["epoch"] == 1
    with pytest.raises(FenceConflict, match="stale"):
        store.renew(
            RESOURCE,
            expected_epoch=first_position["epoch"],
            expected_proof=first_position["proof"],
            authorization=renew_auth,
        )
    renewed_position = store.position(RESOURCE)
    release_auth = _authorization(
        holder,
        operation="release",
        position=renewed_position,
        issued_ms=held["created_ms"] + 3,
    )
    released = store.release(
        RESOURCE,
        expected_epoch=renewed_position["epoch"],
        expected_proof=renewed_position["proof"],
        authorization=release_auth,
    )
    assert released["state"] == "released"
    assert released["epoch"] == 2
    assert store.verify_current(RESOURCE, at_ms=held["created_ms"] + 5) is None
    with pytest.raises(FenceError, match="cannot be restored"):
        store.restore(RESOURCE, held)
    reacquired = _acquire(store, owner, holder, observed_at_ms=held["created_ms"] + 10)
    assert reacquired["epoch"] == 3


def test_concurrent_renew_release_race_has_one_signed_winner(tmp_path, keys):
    owner, holder = keys
    state_dir = tmp_path / "state"
    store = _store(tmp_path, owner)
    _acquire(store, owner, holder)
    position = store.position(RESOURCE)
    authorizations = {
        operation: _authorization(
            holder,
            operation=operation,
            position=position,
            issued_ms=1_800_000_000_009,
        )
        for operation in ("renew", "release")
    }
    context = multiprocessing.get_context("spawn")
    queue = context.Queue()
    processes = [
        context.Process(
            target=_renew_release_worker,
            args=(
                str(state_dir),
                str(tmp_path / "owner.pem"),
                operation,
                authorizations[operation],
                position["epoch"],
                position["proof"],
                queue,
            ),
        )
        for operation in ("renew", "release")
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(20)
        assert process.exitcode == 0
    results = [queue.get(timeout=2) for _ in processes]
    assert results.count("conflict") == 1
    assert len({result for result in results if result != "conflict"}) == 1
    assert store.position(RESOURCE)["epoch"] == 1


def test_signer_rotation_verifies_old_records_and_revocation_fails_closed(
    tmp_path, keys
):
    owner, holder = keys
    store = _store(tmp_path, owner)
    stale_process = _store(tmp_path, owner)
    held = _acquire(store, owner, holder)
    replacement = _key(tmp_path / "replacement.pem", "cluster-fence-2026-09")
    store.rotate_signer(replacement)
    assert store.verify_current(RESOURCE, at_ms=held["created_ms"] + 1) == held
    other_position = stale_process.position("volume:stale-process")
    stale_authorization = _authorization(
        holder,
        operation="acquire",
        position=other_position,
        resource_ref="volume:stale-process",
    )
    with pytest.raises(FenceError, match="not active"):
        stale_process.acquire(
            "volume:stale-process",
            holder.public_key,
            ed25519_fingerprint(holder.public_key),
            holder_embodiment_id=EMBODIMENT,
            body_ref=BODY,
            holder_incarnation_id=INCARNATION,
            holder_key_id=HOLDER_KEY_ID,
            expected_epoch=-1,
            expected_proof=None,
            authorization=stale_authorization,
        )
    with pytest.raises(FenceError, match="inactive"):
        ResourceFenceStore.production(
            tmp_path / "state",
            signer=owner,
            key_id=OWNER_KEY_ID,
            clock=MutableClock(),
            holder_registrars={owner.key_id: owner.public_key},
        )
    store.revoke_signing_key(OWNER_KEY_ID)
    with pytest.raises(InvalidSignature, match="revoked"):
        store.verify_current(RESOURCE, at_ms=held["created_ms"] + 1)


def test_multiprocess_contenders_have_exactly_one_winner(tmp_path, keys):
    owner, holder = keys
    state_dir = tmp_path / "state"
    store = _store(tmp_path, owner)
    _admit(store, owner, holder)
    authorization = _authorization(
        holder, operation="acquire", position=store.position(RESOURCE)
    )
    context = multiprocessing.get_context("spawn")
    queue = context.Queue()
    processes = [
        context.Process(
            target=_race_worker,
            args=(
                str(state_dir),
                str(tmp_path / "owner.pem"),
                str(tmp_path / "holder.pem"),
                RESOURCE,
                authorization,
                queue,
            ),
        )
        for _ in range(8)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(20)
        assert process.exitcode == 0
    results = [queue.get(timeout=2) for _ in processes]
    assert results.count("won") == 1
    assert results.count("conflict") == 7
    assert store.position(RESOURCE)["epoch"] == 0


def test_different_resources_do_not_conflict(tmp_path, keys):
    owner, holder = keys
    state_dir = tmp_path / "state"
    store = _store(tmp_path, owner)
    _admit(store, owner, holder)
    resources = ["volume:one", "volume:two"]
    authorizations = [
        _authorization(
            holder,
            operation="acquire",
            position=store.position(resource),
            resource_ref=resource,
        )
        for resource in resources
    ]
    context = multiprocessing.get_context("spawn")
    queue = context.Queue()
    processes = [
        context.Process(
            target=_race_worker,
            args=(
                str(state_dir),
                str(tmp_path / "owner.pem"),
                str(tmp_path / "holder.pem"),
                resource,
                authorization,
                queue,
            ),
        )
        for resource, authorization in zip(resources, authorizations, strict=True)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(20)
        assert process.exitcode == 0
    assert [queue.get(timeout=2) for _ in processes].count("won") == 2
    assert [store.position(resource)["epoch"] for resource in resources] == [0, 0]


@pytest.mark.parametrize(
    ("boundary", "committed"),
    [
        ("before-begin", False),
        ("after-begin", False),
        ("before-commit", False),
        ("after-commit", True),
    ],
)
def test_process_kill_at_commit_boundaries_recovers_honestly(
    tmp_path, keys, boundary, committed
):
    owner, holder = keys
    state_dir = tmp_path / boundary
    initial = ResourceFenceStore.production(
        state_dir,
        signer=owner,
        key_id=OWNER_KEY_ID,
        clock=MutableClock(),
        holder_registrars={owner.key_id: owner.public_key},
    )
    _admit(initial, owner, holder)
    authorization = _authorization(
        holder, operation="acquire", position=initial.position(RESOURCE)
    )
    context = multiprocessing.get_context("spawn")
    process = context.Process(
        target=_kill_worker,
        args=(
            str(state_dir),
            str(tmp_path / "owner.pem"),
            str(tmp_path / "holder.pem"),
            authorization,
            boundary,
        ),
    )
    process.start()
    process.join(20)
    assert process.exitcode == 71
    recovered = ResourceFenceStore.production(
        state_dir,
        signer=owner,
        key_id=OWNER_KEY_ID,
        clock=MutableClock(),
        holder_registrars={owner.key_id: owner.public_key},
    )
    assert recovered.position(RESOURCE)["epoch"] == (0 if committed else -1)
    assert bool(recovered.get(RESOURCE)) is committed


def test_second_write_failure_rolls_back_position_and_high_water(tmp_path, keys):
    owner, holder = keys
    store = _store(tmp_path, owner)
    database = tmp_path / "state" / "resource-fences.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute(
        "CREATE TRIGGER simulate_disk_full BEFORE INSERT ON events "
        "BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END"
    )
    connection.commit()
    connection.close()
    with pytest.raises(FenceError, match="transaction failed"):
        _acquire(store, owner, holder)
    assert store.position(RESOURCE)["epoch"] == -1


def _renew_test_fence(store, holder):
    position = store.position(RESOURCE)
    return store.renew(RESOURCE, expected_epoch=position['epoch'],
        expected_proof=position['proof'], authorization=_authorization(
            holder, operation='renew', position=position))


def test_bounded_event_retirement_preserves_cas_tombstones_and_rotation(tmp_path, keys, monkeypatch):
    from clusterctl import production_fences as module
    monkeypatch.setattr(module, 'EVENT_HISTORY_KEEP', 8)
    monkeypatch.setattr(module, 'EVENT_RETIREMENT_BATCH', 3)
    owner, holder = keys
    store = _store(tmp_path, owner)
    held = _acquire(store, owner, holder)
    stale_position = store.position(RESOURCE)
    # Real signed legacy history, without the successor's automatic retirement.
    with monkeypatch.context() as legacy:
        legacy.setattr(module.ProductionFenceStore, '_retire_events', lambda *args: 0)
        for _ in range(44):
            held = _renew_test_fence(store, holder)
    position = store.position(RESOURCE)
    database = tmp_path / 'state/resource-fences.sqlite3'
    def retained():
        with closing(sqlite3.connect(database)) as db, db:
            return db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
    assert retained() == 45
    assert store.collect_garbage() == 3
    assert retained() == 42 and store.position(RESOURCE) == position
    def fail(boundary):
        if boundary == 'before-commit':
            raise RuntimeError('injected retirement commit failure')
    store._backend._fault_hook = fail
    with pytest.raises(RuntimeError, match='retirement commit failure'):
        store.collect_garbage()
    assert retained() == 42 and store.position(RESOURCE) == position
    store._backend._fault_hook = None
    while store.collect_garbage():
        pass
    assert retained() == 8
    assert store.verify_current(RESOURCE, at_ms=NOW_MS) == held
    with closing(sqlite3.connect(database)) as db, db:
        checkpoint = json.loads(db.execute('SELECT checkpoint_json FROM event_retirement').fetchone()[0])
    assert checkpoint['retired_events'] == 37 and checkpoint['through_epoch'] == 36
    assert len(checkpoint['chain_sha256']) == 64
    replacement = _key(tmp_path / 'replacement.pem', 'replacement')
    store.rotate_signer(replacement)
    # Current evidence must move before revoking the old authority key.
    held = _renew_test_fence(store, holder)
    store.revoke_signing_key(owner.key_id)
    held = _renew_test_fence(store, holder)
    assert retained() == 8
    with pytest.raises(FenceConflict):
        store.renew(RESOURCE, expected_epoch=stale_position['epoch'],
            expected_proof=stale_position['proof'], authorization=_authorization(
                holder, operation='renew', position=stale_position))
    position = store.position(RESOURCE)
    store.release(RESOURCE, expected_epoch=position['epoch'], expected_proof=position['proof'],
        authorization=_authorization(holder, operation='release', position=position))
    tombstone = store.position(RESOURCE)
    assert tombstone['current'] is False
    assert store.collect_garbage() == 0
    assert store.position(RESOURCE) == tombstone
    assert store.verify_current(RESOURCE, at_ms=NOW_MS) is None
    verifier = ResourceFenceStore.production_verifier(tmp_path / 'state')
    assert verifier.position(RESOURCE) == tombstone
    with pytest.raises(FenceError, match='verifier-only'):
        verifier.collect_garbage()


def test_event_retirement_rejects_corrupt_history_without_advancing_authority(tmp_path, keys, monkeypatch):
    from clusterctl import production_fences as module
    monkeypatch.setattr(module, 'EVENT_HISTORY_KEEP', 2)
    owner, holder = keys
    store = _store(tmp_path, owner)
    _acquire(store, owner, holder)
    with monkeypatch.context() as legacy:
        legacy.setattr(module.ProductionFenceStore, '_retire_events', lambda *args: 0)
        for _ in range(4):
            _renew_test_fence(store, holder)
    position = store.position(RESOURCE)
    database = tmp_path / 'state/resource-fences.sqlite3'
    with closing(sqlite3.connect(database)) as db, db:
        evidence = json.loads(db.execute('SELECT evidence_json FROM events WHERE epoch=0').fetchone()[0])
        evidence['signature'] = 'corrupt'
        db.execute('UPDATE events SET evidence_json=? WHERE epoch=0', (json.dumps(evidence),))
    with pytest.raises(InvalidSignature, match='historical'):
        _renew_test_fence(store, holder)
    assert store.position(RESOURCE) == position
    with closing(sqlite3.connect(database)) as db, db:
        assert db.execute('SELECT COUNT(*) FROM events').fetchone()[0] == 5
        assert db.execute('SELECT COUNT(*) FROM event_retirement').fetchone()[0] == 0


def test_default_event_history_stays_bounded_during_ordinary_renewal(tmp_path, keys):
    from clusterctl.production_fences import EVENT_HISTORY_KEEP
    owner, holder = keys
    store = _store(tmp_path, owner)
    _acquire(store, owner, holder)
    for _ in range(EVENT_HISTORY_KEEP + 4):
        current = _renew_test_fence(store, holder)
    with closing(sqlite3.connect(tmp_path / 'state/resource-fences.sqlite3')) as db, db:
        assert db.execute('SELECT COUNT(*) FROM events').fetchone()[0] == EVENT_HISTORY_KEEP
        checkpoint = json.loads(db.execute('SELECT checkpoint_json FROM event_retirement').fetchone()[0])
    assert checkpoint['retired_events'] == 5
    assert store.verify_current(RESOURCE, at_ms=NOW_MS) == current


def test_history_maintenance_cli_reuses_preflight_and_owned_authority(tmp_path, keys, monkeypatch, capsys):
    from types import SimpleNamespace
    from clusterctl import onboarding_authority as operator
    owner, _ = keys
    store = _store(tmp_path, owner)
    config, signer = {'retained': True}, object()
    calls = []
    def preflight(path):
        calls.append(('preflight', path))
        return config, signer
    def owned(value, selected):
        assert value is config and selected is signer
        calls.append(('owned', None))
        return SimpleNamespace(_store=store)
    def forbidden(*args, **kwargs):
        pytest.fail('history maintenance started a server')
    monkeypatch.setattr(operator, 'preflight', preflight)
    monkeypatch.setattr(operator, 'owned_authority', owned)
    monkeypatch.setattr(operator, 'AdmissionTCPServer', forbidden)
    path = tmp_path / 'existing-config.json'
    assert operator.main(['--config', str(path), '--retire-history']) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == dict(schema='cluster-admission-history-retirement/v1',
                         retired_events=0, complete=True, error=None)
    assert calls == [('preflight', path), ('owned', None)]


@pytest.mark.parametrize('failure,expired,expected_error', [
    ('deadline', True, None),
    ('interrupted', True, None),
    ('interrupted', False, 'retirement-batch-unavailable'),
    ('integrity', True, 'retirement-batch-unavailable'),
])
def test_history_operator_distinguishes_budget_expiry_from_unavailability(
        monkeypatch, failure, expired, expected_error):
    from types import SimpleNamespace
    from clusterctl import onboarding_authority as operator
    clock, calls = [0], []

    def collect_garbage(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return 32
        clock[0] = 1_000_000_000 if expired else 100_000_000
        if failure == 'deadline':
            raise FenceError('resource fence maintenance deadline expired')
        if failure == 'interrupted':
            # Use the real SQLite interruption shape observed in production.
            with closing(sqlite3.connect(':memory:')) as connection:
                connection.set_progress_handler(lambda: 1, 1)
                try:
                    connection.execute('SELECT 1').fetchone()
                except sqlite3.OperationalError as cause:
                    assert cause.sqlite_errorcode == sqlite3.SQLITE_INTERRUPT
                    raise FenceError('production fence transaction failed') from cause
            pytest.fail('SQLite did not interrupt the query')
        raise FenceError('historical checkpoint signature rejected')

    monkeypatch.setattr(operator.time, 'monotonic_ns', lambda: clock[0])
    monkeypatch.setattr(operator.time, 'sleep', lambda _: None)
    authority = SimpleNamespace(_store=SimpleNamespace(collect_garbage=collect_garbage))
    assert operator.retire_history(authority, 1) == dict(
        schema='cluster-admission-history-retirement/v1',
        retired_events=32, complete=False, error=expected_error)
    assert len(calls) == 2


def test_retirement_deadline_rolls_back_without_touching_position(tmp_path, keys):
    import time
    owner, holder = keys
    store = _store(tmp_path, owner)
    _acquire(store, owner, holder)
    position = store.position(RESOURCE)
    with pytest.raises(FenceError, match='deadline'):
        store.collect_garbage(deadline_ns=time.monotonic_ns() - 1)
    assert store.position(RESOURCE) == position


def test_retirement_checkpoint_tampering_rolls_back_next_renewal(tmp_path, keys, monkeypatch):
    from clusterctl import production_fences as module
    monkeypatch.setattr(module, 'EVENT_HISTORY_KEEP', 2)
    owner, holder = keys
    store = _store(tmp_path, owner)
    _acquire(store, owner, holder)
    for _ in range(4):
        _renew_test_fence(store, holder)
    position = store.position(RESOURCE)
    with closing(sqlite3.connect(tmp_path / 'state/resource-fences.sqlite3')) as db, db:
        checkpoint = json.loads(db.execute('SELECT checkpoint_json FROM event_retirement').fetchone()[0])
        checkpoint['retired_events'] += 1
        db.execute('UPDATE event_retirement SET checkpoint_json=?', (json.dumps(checkpoint),))
    with pytest.raises(InvalidSignature, match='historical'):
        _renew_test_fence(store, holder)
    assert store.position(RESOURCE) == position


def _legacy_history(store, holder, monkeypatch, renewals):
    from clusterctl import production_fences as module
    with monkeypatch.context() as legacy:
        legacy.setattr(module.ProductionFenceStore, '_retire_events', lambda *args: 0)
        for _ in range(renewals):
            held = _renew_test_fence(store, holder)
    return held


def _tables(database):
    with closing(sqlite3.connect(database)) as db:
        return {name: db.execute(f'SELECT * FROM "{name}" ORDER BY 1, 2').fetchall()
                for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def test_storage_compaction_waits_for_signed_retirement(tmp_path, keys, monkeypatch):
    import time
    from clusterctl import production_fences as module
    monkeypatch.setattr(module, 'EVENT_HISTORY_KEEP', 8)
    owner, holder = keys
    store = _store(tmp_path, owner)
    _acquire(store, owner, holder)
    _legacy_history(store, holder, monkeypatch, 20)
    database = tmp_path / 'state/resource-fences.sqlite3'
    before = _tables(database)
    with pytest.raises(FenceError, match='retirement incomplete'):
        store.compact_storage(deadline_ns=time.monotonic_ns() + 10**10, min_free_bytes=0)
    assert _tables(database) == before


def test_storage_compaction_returns_space_and_keeps_every_record(tmp_path, keys, monkeypatch):
    import time
    from clusterctl import production_fences as module
    monkeypatch.setattr(module, 'EVENT_HISTORY_KEEP', 8)
    monkeypatch.setattr(module, 'EVENT_RETIREMENT_BATCH', 64)
    owner, holder = keys
    store = _store(tmp_path, owner)
    _acquire(store, owner, holder)
    _legacy_history(store, holder, monkeypatch, 400)
    while store.collect_garbage():
        pass
    database = tmp_path / 'state/resource-fences.sqlite3'
    retained = _tables(database)
    position = store.position(RESOURCE)
    skipped = store.compact_storage(deadline_ns=time.monotonic_ns() + 10**10)
    assert skipped['compacted'] is False and _tables(database) == retained
    receipt = store.compact_storage(deadline_ns=time.monotonic_ns() + 10**10, min_free_bytes=1)
    assert receipt['compacted'] is True and receipt['after_bytes'] < receipt['before_bytes']
    assert receipt['reusable_bytes'] == 0
    assert database.stat().st_size == receipt['after_bytes']
    assert _tables(database) == retained and store.position(RESOURCE) == position
    held = _renew_test_fence(store, holder)
    assert store.verify_current(RESOURCE, at_ms=NOW_MS) == held


def test_storage_compaction_deadline_leaves_original_file(tmp_path, keys, monkeypatch):
    import time
    owner, holder = keys
    store = _store(tmp_path, owner)
    _acquire(store, owner, holder)
    database = tmp_path / 'state/resource-fences.sqlite3'
    before = _tables(database)
    with pytest.raises(FenceError, match='deadline'):
        store.compact_storage(deadline_ns=time.monotonic_ns() - 1, min_free_bytes=0)
    assert _tables(database) == before


@pytest.mark.parametrize('failure,error', [
    (None, None), ('incomplete', 'retirement-incomplete'), ('broken', 'compaction-unavailable')])
def test_compaction_cli_reports_bounded_receipt(tmp_path, monkeypatch, capsys, failure, error):
    from types import SimpleNamespace
    from clusterctl import onboarding_authority as operator
    def compact_storage(**kwargs):
        assert kwargs['deadline_ns'] > 0
        if failure == 'incomplete':
            raise FenceError('resource fence history retirement incomplete')
        if failure == 'broken':
            raise FenceError('resource fence storage compaction changed evidence')
        return dict(schema='resource-fence-storage-compaction/v1', compacted=True,
                    before_bytes=10, after_bytes=5, reusable_bytes=0, rewrite_ms=1)
    monkeypatch.setattr(operator, 'preflight', lambda path: ({}, object()))
    monkeypatch.setattr(operator, 'owned_authority', lambda value, signer: SimpleNamespace(
        _store=SimpleNamespace(compact_storage=compact_storage)))
    monkeypatch.setattr(operator, 'AdmissionTCPServer', lambda *a, **k: pytest.fail('server started'))
    code = operator.main(['--config', str(tmp_path / 'c.json'), '--compact-storage'])
    result = json.loads(capsys.readouterr().out)
    assert result['error'] == error and code == (0 if error is None else 1)


def test_revoke_holder_command_closes_one_enrollment_and_can_be_repeated(
        tmp_path, keys, monkeypatch, capsys):
    from types import SimpleNamespace
    from clusterctl import onboarding_authority as operator
    owner, holder = keys
    store = _store(tmp_path, owner)
    held = _acquire(store, owner, holder)
    position = store.position(RESOURCE)
    monkeypatch.setattr(operator, 'preflight', lambda path: ({}, object()))
    monkeypatch.setattr(operator, 'owned_authority', lambda value, signer: SimpleNamespace(_store=store))
    monkeypatch.setattr(operator, 'AdmissionTCPServer', lambda *a, **k: pytest.fail('server started'))

    def run(key_id):
        code = operator.main(['--config', str(tmp_path / 'c.json'), '--revoke-holder', key_id])
        return code, json.loads(capsys.readouterr().out)

    empty = dict(schema='cluster-admission-holder-revocation/v1', already_revoked=False,
                 retired_positions=0, error=None)
    # A mistyped key is refused by name and leaves the live lease alone.
    assert run('nobody') == (1, dict(empty, holder_key_id='nobody', revoked=False,
                                     error='holder-not-enrolled'))
    assert store.position(RESOURCE) == position
    assert run(HOLDER_KEY_ID) == (0, dict(empty, holder_key_id=HOLDER_KEY_ID, revoked=True,
                                          retired_positions=1))
    assert store.verify_current(RESOURCE, at_ms=held['created_ms'] + 1) is None
    closed = store.position(RESOURCE)
    assert closed['epoch'] == position['epoch'] + 1
    # Repeating it after a lost answer succeeds and changes nothing more.
    assert run(HOLDER_KEY_ID) == (0, dict(empty, holder_key_id=HOLDER_KEY_ID, revoked=True,
                                          already_revoked=True))
    assert store.position(RESOURCE) == closed
    with pytest.raises(FenceError):
        _admit(store, owner, holder)


def test_revoke_holder_command_reports_an_unavailable_database(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace
    from clusterctl import onboarding_authority as operator

    def broken(key_id):
        raise FenceError('production fence transaction failed')
    monkeypatch.setattr(operator, 'preflight', lambda path: ({}, object()))
    monkeypatch.setattr(operator, 'owned_authority', lambda value, signer: SimpleNamespace(
        _store=SimpleNamespace(revoke_holder_key=broken)))
    code = operator.main(['--config', str(tmp_path / 'c.json'), '--revoke-holder', HOLDER_KEY_ID])
    result = json.loads(capsys.readouterr().out)
    assert code == 1 and result['revoked'] is False and result['error'] == 'revocation-unavailable'
