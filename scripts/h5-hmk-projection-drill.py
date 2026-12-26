#!/usr/bin/env python3
"""Run H5 against the exact pinned kit CLI and real SQLite databases.

The installed Matrix says which contract: v1 (HMK) or v2 (DMK)."""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from clusterctl.hmk_projection import (
    PinnedHMKTransport,
    restore_hmk_database,
    snapshot_hmk_database,
)
from clusterctl.matrix_host import _matrix_api, projection_kit

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = {"HMK": "v1", "DMK": "v2"}


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--hmk-checkout", "--dmk-checkout", type=Path, required=True, dest="checkout"
    )
    args = parser.parse_args()
    kit, commit = projection_kit(_matrix_api()["memory_projection"])
    name, version = kit.lower(), VERSIONS[kit]
    fixture = ROOT / "tests" / "fixtures" / f"dm034-vector-{version}.json"
    vectors = json.loads(fixture.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="daimon-h5-") as temporary:
        scratch = Path(temporary)
        peer_a = scratch / "peer-a"
        peer_b = scratch / "peer-b"
        peer_a.mkdir(mode=0o700)
        peer_b.mkdir(mode=0o700)
        first = PinnedHMKTransport(
            args.checkout, peer_a, instance_id=f"{name}:vector-instance"
        )
        second = PinnedHMKTransport(
            args.checkout, peer_b, instance_id=f"{name}:vector-instance"
        )
        request = vectors[f"{name}_project_request"]
        receipt_a = first("apply", request)
        if first("apply", request) != receipt_a:
            raise RuntimeError("exact HMK replay changed")
        receipt_b = second("apply", request)
        if receipt_b != receipt_a:
            raise RuntimeError("peer logical receipts diverged")
        rebuild = first(
            "rebuild-apply",
            {
                "schema": f"{name}.daimon-projection.rebuild-apply/{version}",
                "plan": vectors["rebuild_plan"][f"{name}_plan"],
            },
        )
        snapshot = scratch / "peer-a.snapshot.sqlite"
        evidence = snapshot_hmk_database(peer_a, snapshot)
        restored = scratch / "peer-a-restored"
        restored_evidence = restore_hmk_database(snapshot, restored)
        if evidence != restored_evidence:
            raise RuntimeError("restored HMK digest changed")
        # Mutation in A must not cross the separately configured peer base.
        (peer_a / "library.db").write_bytes(b"synthetic-disposable-view-loss")
        if second("apply", request) != receipt_b:
            raise RuntimeError("peer HMK state was not independent")
        result = {
            "schema": "h5-hmk-projection-drill/v1",
            "ok": True,
            f"{name}_commit": commit,
            "exact_replay": "verified",
            "atomic_rebuild": "verified",
            "snapshot_restore": "verified",
            "peer_independence": "verified",
            "projection_receipt_hash": digest(receipt_a),
            "rebuild_receipt_hash": digest(rebuild),
            "snapshot": evidence,
            "state": "temporary-removed",
        }
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
