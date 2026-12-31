"""Keep a body's bound visibility installation current after an automatic profile renewal.

A visibility installation is signed over the exact runtime bundle digest. An
automatic operator-profile renewal publishes a successor bundle, so the body's
next signed start refuses the installation unless the owner re-attests it. This
helper re-issues it with the SDK that serves the runtime, only when the
installation was bound to the bundle that a published automatic renewal replaced,
or was signed under a manifest that an enrollment or retirement has since replaced.
Every other mismatch is left alone and reported.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from pathlib import Path

SCHEMA = 'cluster-renewal-visibility/v1'
RENEWAL_PREFIXES = ('.profile-renewal-', '.authority-update-')
MAX_DOCUMENT = 4 * 1024 * 1024
UNRELATED_EXIT = 3


def emit(value):
    print(json.dumps({'schema': SCHEMA, **value}, sort_keys=True), flush=True)


def read_document(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_DOCUMENT + 1)
    if len(raw) > MAX_DOCUMENT:
        raise ValueError('renewal_visibility_document_too_large')
    return json.loads(raw)


def digest(value):
    from daimon_matrix.canonical import canonical_bytes
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def renewed_from(root, installed_sha256):
    """The installation names the bundle a published automatic change replaced."""
    prefix = tuple('.' + root.name + item for item in RENEWAL_PREFIXES)
    for entry in sorted(root.parent.iterdir(), key=lambda item: item.name, reverse=True):
        if not entry.name.startswith(prefix) or entry.is_symlink() or not entry.is_dir():
            continue
        previous = entry / 'checkpoint' / 'runtime.json'
        if not (entry / 'published.json').is_file() or not previous.is_file():
            continue
        if digest(read_document(previous)) == installed_sha256:
            return True
    return False


def signed_before_enrollment(bundle, envelope):
    """The being gained or lost a body since: the installation names an earlier manifest.

    A rollout applied by hand retains no replaced bundle beside the runtime. The
    signature itself is verified in the runtime's own history before signing again.
    """
    named = envelope.get('binding', {}).get('body', {}).get('manifest_hash')
    return isinstance(named, str) and any(
        digest(epoch['manifest']) == named for epoch in bundle.get('authority_history', []))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--installation', type=Path, required=True)
    parser.add_argument('--password-fd', type=int, required=True)
    args = parser.parse_args(argv)
    root, installation = args.source, args.installation
    password = bytearray()
    try:
        bundle = read_document(root / 'runtime.json')
        bundle_sha256 = digest(bundle)
        envelope = read_document(installation)
        installed = envelope['document']['application_sha256']
        if installed == bundle_sha256:
            emit({'state': 'current'})
            return 0
        if not (renewed_from(root, installed) or signed_before_enrollment(bundle, envelope)):
            emit({'state': 'unrelated'})
            return UNRELATED_EXIT
        with os.fdopen(os.dup(args.password_fd), 'rb') as stream:
            password = bytearray(stream.read(4097))
        if not 1 <= len(password) <= 4096:
            raise ValueError('renewal_visibility_password_rejected')
        from daimon_matrix import daemon, native_egress, runtime
        from daimon_matrix.operator_messaging import _reissue_installation

        def clock():
            return time.time_ns() // 1_000_000

        def reader():
            return bytearray(password)

        lock = daemon.acquire_lock(root)
        try:
            current = runtime.load_runtime(
                root, 'runtime.json', reader, clock=clock,
                egress=native_egress.closed_visibility(clock=clock, catalog_mode='migrate'))
            result = _reissue_installation(current, installation, application_sha256=bundle_sha256)
            # The signed start checks exactly this; refuse to report success otherwise.
            runtime.load_runtime(
                root, 'runtime.json', reader, clock=clock,
                egress_factory=daemon._visibility_factory(installation, clock=clock))
        finally:
            os.close(lock)
        emit({'state': 'reissued', 'reissued': result.get('reissued') is True,
              'installation_generation': result.get('installation_generation')})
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
    raise SystemExit(main())
