"""Serve the existing canonical Cluster admission DB as its current owner.

Load the already-configured fence signer in the root service process, verify
it against the existing database, then permanently drop to that DB's owner.
No Matrix Root key is loaded, no key is copied, no ownership is changed and
no alternate admission database is initialized.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path

from . import being_seed, onboarding_release
from .admission import AdmissionAuthority, AdmissionTCPServer
from .fences import Ed25519Signer, FenceError, FenceNotFound
from .onboarding import OnboardingError
from .production_fences import DATABASE_SCHEMA, ed25519_fingerprint


def preflight(path: Path) -> tuple[dict, Ed25519Signer]:
    raw = onboarding_release.regular(path, uid=0, limit=65536)
    value = json.loads(raw)
    if (os.geteuid() != 0 or path.stat().st_mode & 0o077
            or not isinstance(value, dict) or set(value) != {'schema', 'state_dir',
                'runtime_uid', 'runtime_gid', 'authority_key', 'authority_key_id', 'holder_registrars', 'port'}
            or value['schema'] != 'cluster-onboarding-admission-service/v1'
            or type(value['runtime_uid']) is not int or value['runtime_uid'] <= 0
            or type(value['runtime_gid']) is not int or value['runtime_gid'] < 0
            or type(value['port']) is not int or not 1024 <= value['port'] <= 65535
            or not isinstance(value['holder_registrars'], dict) or not value['holder_registrars']
            or any(not isinstance(value[k], str) or not Path(value[k]).is_absolute()
                   for k in ('state_dir', 'authority_key'))):
        raise OnboardingError('canonical_onboarding_authority_required')
    root = being_seed._path(Path(value['state_dir']))
    database = root / 'resource-fences.sqlite3'
    being_seed._path(database)
    for target, directory in [(root, True), (database, False)]:
        info = target.stat()
        if (info.st_uid != value['runtime_uid'] or info.st_gid != value['runtime_gid']
                or info.st_mode & 0o077 or (stat.S_ISDIR(info.st_mode) if directory else
                    stat.S_ISREG(info.st_mode) and info.st_nlink == 1) is not True):
            raise OnboardingError('canonical_onboarding_authority_required')
    signer = Ed25519Signer(value['authority_key'], value['authority_key_id'])
    for key_id, public in value['holder_registrars'].items():
        if not isinstance(key_id, str) or not key_id or not isinstance(public, str):
            raise OnboardingError('canonical_onboarding_authority_required')
        ed25519_fingerprint(public)
    with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as connection:
        schema = connection.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()
        selected = connection.execute('SELECT public_key,state FROM signing_keys WHERE key_id=?',
                                      (signer.key_id,)).fetchone()
        registrars = dict(connection.execute("SELECT key_id,public_key FROM holder_registrars WHERE state='active'"))
    if (schema != (DATABASE_SCHEMA,) or selected != (signer.public_key, 'active')
            or registrars != value['holder_registrars']):
        raise OnboardingError('canonical_onboarding_authority_conflict')
    return value, signer


def owned_authority(value: dict, signer: Ed25519Signer) -> AdmissionAuthority:
    """Keep serving and local maintenance under the same permanent UID drop."""
    os.setgroups([])
    os.setgid(value['runtime_gid'])
    os.setuid(value['runtime_uid'])
    if os.geteuid() != value['runtime_uid'] or os.getegid() != value['runtime_gid']:
        raise OnboardingError('canonical_onboarding_authority_required')
    return AdmissionAuthority(value['state_dir'], signer=signer,
                              holder_registrars=value['holder_registrars'])


def serve(value: dict, signer: Ed25519Signer) -> None:
    authority = owned_authority(value, signer)
    server = AdmissionTCPServer(('127.0.0.1', value['port']), authority)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def retire_history(authority: AdmissionAuthority, seconds: int) -> dict:
    deadline = time.monotonic_ns() + seconds * 1_000_000_000
    retired, complete, error = 0, False, None
    try:
        while time.monotonic_ns() < deadline:
            count = authority._store.collect_garbage(deadline_ns=deadline)
            retired += count
            if count == 0:
                complete = True
                break
            # Do not monopolize the SQLite writer while draining a large old
            # backlog. Renewals keep their ordinary path and lease deadlines.
            time.sleep(min(0.01, max(0, (deadline - time.monotonic_ns()) / 1_000_000_000)))
    except FenceError as exception:
        # Retain earlier committed batches; the failed batch rolls back. Never
        # expose SQLite/custody details in the bounded operator receipt.
        cause = exception.__cause__
        interrupted = (isinstance(cause, sqlite3.OperationalError)
                       and getattr(cause, 'sqlite_errorcode', None) == sqlite3.SQLITE_INTERRUPT)
        explicit_deadline = str(exception) == 'resource fence maintenance deadline expired'
        if not (time.monotonic_ns() >= deadline and (interrupted or explicit_deadline)):
            error = 'retirement-batch-unavailable'
    return dict(schema='cluster-admission-history-retirement/v1',
                retired_events=retired, complete=complete, error=error)


def compact_storage(authority: AdmissionAuthority, seconds: int) -> dict:
    """One bounded rewrite after retirement completes; never a retirement substitute."""
    deadline = time.monotonic_ns() + seconds * 1_000_000_000
    try:
        return dict(authority._store.compact_storage(deadline_ns=deadline), error=None)
    except FenceError as exception:
        cause = exception.__cause__
        interrupted = (isinstance(cause, sqlite3.OperationalError)
                       and getattr(cause, 'sqlite_errorcode', None) == sqlite3.SQLITE_INTERRUPT)
        error = ('retirement-incomplete' if str(exception) == 'resource fence history retirement incomplete'
                 else 'deadline' if time.monotonic_ns() >= deadline and (
                     interrupted or str(exception) == 'resource fence maintenance deadline expired')
                 else 'compaction-unavailable')
        return dict(schema='resource-fence-storage-compaction/v1', compacted=False, error=error)


def revoke_holder(authority: AdmissionAuthority, holder_key_id: str) -> dict:
    """Close one enrollment for good. The body it admitted stops at its next renewal.

    This is hosting admission on this host only: it says nothing about which
    bodies the being has, which stays with the being's root holders.
    """
    result = dict(schema='cluster-admission-holder-revocation/v1', holder_key_id=holder_key_id,
                  revoked=False, already_revoked=False, retired_positions=0, error=None)
    try:
        result.update(authority._store.revoke_holder_key(holder_key_id))
    except FenceNotFound:
        result['error'] = 'holder-not-enrolled'
    except FenceError:
        result['error'] = 'revocation-unavailable'
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument('--check', action='store_true')
    operation.add_argument('--retire-history', action='store_true')
    operation.add_argument('--compact-storage', action='store_true')
    operation.add_argument('--revoke-holder', metavar='HOLDER_KEY_ID')
    parser.add_argument('--retirement-seconds', type=int, default=30)
    args = parser.parse_args(argv)
    if not 1 <= args.retirement_seconds <= 60:
        parser.error('--retirement-seconds must be between1 and60')
    try:
        value, signer = preflight(args.config)
        if args.check:
            print(json.dumps({'configured': True, 'existing_authority_verified': True}))
        elif args.retire_history:
            result = retire_history(owned_authority(value, signer), args.retirement_seconds)
            print(json.dumps(result))
            return 0 if result['complete'] else 1
        elif args.compact_storage:
            result = compact_storage(owned_authority(value, signer), args.retirement_seconds)
            print(json.dumps(result))
            return 0 if result['error'] is None else 1
        elif args.revoke_holder is not None:
            result = revoke_holder(owned_authority(value, signer), args.revoke_holder)
            print(json.dumps(result))
            return 0 if result['revoked'] else 1
        else:
            serve(value, signer)
        return 0
    except Exception:
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
