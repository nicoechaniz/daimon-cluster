"""Sign a body's tribe mailbox again after its being gained or lost a body.

The tribe application and the selector that pins it are signed under the being's
current manifest. Enrolling or retiring a body advances that manifest, so the
next start would refuse a mailbox whose content did not change at all. This
helper signs both again with the body's own key and the SDK that serves them,
while the runtime is stopped. The previous signatures must be authentic in the
runtime's own verified history; anything else is left alone and reported.

Repeating it after an interruption finishes the same change.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from pathlib import Path

SCHEMA = 'cluster-renewal-tribe/v1'
OPERATIONS = uuid.UUID('6f0c5c0e-2a4f-5d0e-9b53-0c8f3b1d7a11')


def emit(value):
    print(json.dumps({'schema': SCHEMA, **value}, sort_keys=True), flush=True)


def signed_under(group_root: Path) -> str:
    """The manifest the selector names; public, no key is read."""
    from clusterctl import being_seed

    packet = being_seed._read(group_root / 'selection.json', limit=being_seed.MAX_SELECTION)
    return packet['binding']['body']['manifest_hash']


def present(root: Path) -> str:
    from daimon_matrix.operator_rebirth import authority_from_runtime_bundle

    from clusterctl import being_seed

    bundle = being_seed._read(root / 'runtime.json', limit=being_seed.MAX_SELECTION)
    return authority_from_runtime_bundle(bundle).manifest.digest


def sign_again(root: Path, group_root: Path, reader, *, clock) -> dict:
    from daimon_matrix import daemon, native_egress, runtime
    from daimon_matrix.operator_messaging import republish

    from clusterctl import onboarding_peer
    from clusterctl.onboarding import digest

    seed = onboarding_peer.being_seed
    lock = daemon.acquire_lock(root)
    try:
        bundle = seed._read(root / 'runtime.json', limit=seed.MAX_SELECTION)
        options = {}
        authorities = onboarding_peer.approved_membership_authorities(group_root, bundle)
        if authorities:
            options['relationship_authorities'] = authorities
        current = runtime.load_runtime(
            root, 'runtime.json', reader, clock=clock,
            egress=native_egress.closed_visibility(clock=clock, catalog_mode='migrate'), **options)
        published = republish(current, group_root / 'application')
        before = digest(seed._read(group_root / 'selection.json', limit=seed.MAX_SELECTION))
        selected = onboarding_peer.republish_group_selection(
            current, group_root, expected_selection_sha256=before,
            operation_id=str(uuid.uuid5(OPERATIONS, before + ':' + present(root))))
        # The start checks exactly this.
        if onboarding_peer.approved_group_application(current, group_root) is None:
            raise ValueError('renewal_tribe_selection_missing')
        return {'application': published['status'],
                'application_sha256': selected['application_sha256']}
    finally:
        os.close(lock)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--tribe-root', type=Path, required=True)
    parser.add_argument('--password-fd', type=int, required=True)
    args = parser.parse_args(argv)
    password = bytearray()
    try:
        if signed_under(args.tribe_root) == present(args.source):
            emit({'state': 'current'})
            return 0
        with os.fdopen(os.dup(args.password_fd), 'rb') as stream:
            password = bytearray(stream.read(4097))
        if not 1 <= len(password) <= 4096:
            raise ValueError('renewal_tribe_password_rejected')
        result = sign_again(args.source, args.tribe_root, lambda: bytearray(password),
                            clock=lambda: time.time_ns() // 1_000_000)
        emit({'state': 'reissued', **result})
        return 0
    except Exception as error:
        code = error.args[0] if error.args and isinstance(error.args[0], str) else type(error).__name__
        emit({'state': 'failed', 'error': code[:120]})
        return 1
    finally:
        password[:] = b'\x00' * len(password)
        try:
            os.close(args.password_fd)
        except OSError:
            pass


if __name__ == '__main__':
    # The selected SDK of a native body does not carry the parent's own package.
    sys.path.append(str(Path(__file__).resolve().parents[1]))
    raise SystemExit(main())
