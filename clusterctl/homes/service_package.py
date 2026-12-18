"""Closed Node HTTP package contract; no install hooks, network or shell."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import uuid
from functools import wraps

from .. import being_seed
from ..onboarding_input import relative as release_relative

MiB = 1024**2
# Operator-selected per-service intake limits. A receiver capability may name
# any of these fields; absent fields keep the original defaults, so existing
# grants (and their capability digests) are unchanged. Nothing in an owner
# request or package can select a limit.
DEFAULT_LIMITS = {'archive_bytes': 32 * MiB, 'unpacked_bytes': 128 * MiB, 'file_bytes': 32 * MiB}
CEILINGS = {'archive_bytes': 256 * MiB, 'unpacked_bytes': 256 * MiB, 'file_bytes': 96 * MiB}
LIMIT_FIELDS = tuple(DEFAULT_LIMITS)
MAX_ARCHIVE = DEFAULT_LIMITS['archive_bytes']
MAX_UNPACKED = DEFAULT_LIMITS['unpacked_bytes']
MAX_FILES = 4096
MANIFEST_BYTES = 4 * MiB
CHUNK = MiB
ENVELOPE_OVERHEAD = 65536
DEFAULT_SERVICE_RECEIPTS = 128
MAX_SERVICE_RECEIPTS = 512
HEX = re.compile(r'[a-f0-9]{64}')
NAME = re.compile(r'[a-z][a-z0-9-]{0,47}')
RESERVED = {'access', 'interaction', 'cluster', 'owner', 'api', 'r', 'view', 'works',
            'catalog', 'fonts', 'homemaker', 'review-notes', 'service-access'}


def closed(function):
    @wraps(function)
    def checked(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except (TypeError, KeyError, AttributeError, tarfile.TarError) as error:
            raise ValueError('invalid_service_contract') from error
    return checked


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def exact(value, keys, error):
    if not isinstance(value, dict) or set(value) != set(keys.split()):
        raise ValueError(error)


def relative(value):
    if (not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_./-]{1,240}', value)
            or any(p in {'', '.', '..'} for p in value.split('/'))):
        raise ValueError('service_package_path_denied')
    return value


def path(value):
    if (not isinstance(value, str) or not value.startswith('/')
            or not re.fullmatch(r'/[A-Za-z0-9_./-]+', value)):
        raise ValueError('service_operator_path_required')
    relative(value[1:])
    return Path(value)


def limits(value=None):
    """Return the selected receiver's closed intake limits (defaults when absent)."""
    value = value or {}
    selected = {k: value.get(k, default) for k, default in DEFAULT_LIMITS.items()}
    for k, v in selected.items():
        if type(v) is not int or not MiB <= v <= CEILINGS[k]:
            raise ValueError('invalid_service_limits')
    if selected['file_bytes'] > selected['unpacked_bytes']:
        raise ValueError('invalid_service_limits')
    return selected


def encoded_bytes(selected):
    """Largest base64 package text for the selected archive bound."""
    return 4 * -(-selected['archive_bytes'] // 3)


def envelope_bytes(selected):
    return encoded_bytes(selected) + ENVELOPE_OVERHEAD


def transfer_seconds(selected):
    """Extra finite deadline for archives above the default (4 MiB per second)."""
    return max(0, -(-(selected['archive_bytes'] - MAX_ARCHIVE) // (4 * MiB)))


@closed
def manifest(value):
    exact(value, 'schema service runtime entry state_schema health files', 'invalid_service_package')
    if (value['schema'] != 'dm.home-service-package/v1' or value['runtime'] != 'node24-http'
            or not isinstance(value['service'], str) or not NAME.fullmatch(value['service'])
            or not isinstance(value['state_schema'], str) or not NAME.fullmatch(value['state_schema'])):
        raise ValueError('invalid_service_package')
    relative(value['entry'])
    exact(value['health'], 'path sha256', 'invalid_service_health')
    if (not re.fullmatch(r'/[a-zA-Z0-9_/-]{0,128}', value['health']['path'])
            or not HEX.fullmatch(value['health']['sha256'])):
        raise ValueError('invalid_service_health')
    files = value['files']
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise ValueError('service_package_capacity')
    for row in files:
        exact(row, 'path sha256', 'invalid_service_file')
        relative(row['path'])
        if row['path'] == 'service.json' or not HEX.fullmatch(row['sha256']):
            raise ValueError('invalid_service_file')
    names = [r['path'] for r in files]
    if len(set(names)) != len(names) or value['entry'] not in names:
        raise ValueError('invalid_service_file')
    return value


@closed
def inspect(stream, expected, selected=None):
    """Verify a seekable archive without extracting or holding its members.

    Returns the manifest and {name: (offset, size, sha256)}. Tar extract is never
    used; members are hashed in bounded chunks so memory stays independent of
    the selected archive size.
    """
    selected = limits(selected)
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    if size > selected['archive_bytes'] or not isinstance(expected, str) or not HEX.fullmatch(expected):
        raise ValueError('service_package_digest_mismatch')
    stream.seek(0)
    digest = hashlib.sha256()
    while chunk := stream.read(CHUNK):
        digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValueError('service_package_digest_mismatch')
    stream.seek(0)
    members, total, raw_manifest = {}, 0, None
    with tarfile.open(fileobj=stream, mode='r:') as archive:
        for member in archive:
            name = relative(member.name)
            total += member.size
            if (not member.isfile() or member.issparse() or member.pax_headers
                    or member.mode & 0o7022 or name in members
                    or member.size > selected['file_bytes'] or total > selected['unpacked_bytes']
                    or len(members) >= MAX_FILES + 1
                    or name == 'service.json' and member.size > MANIFEST_BYTES):
                raise ValueError('service_package_member_denied')
            source = archive.extractfile(member)
            if source is None:
                raise ValueError('service_package_member_denied')
            digest, count, kept = hashlib.sha256(), 0, bytearray()
            with source:
                while chunk := source.read(min(CHUNK, member.size + 1 - count) or 1):
                    count += len(chunk)
                    if count > member.size:
                        break
                    digest.update(chunk)
                    if name == 'service.json':
                        kept.extend(chunk)
            if count != member.size:
                raise ValueError('service_package_member_denied')
            if name == 'service.json':
                raw_manifest = bytes(kept)
            members[name] = (member.offset_data, member.size, digest.hexdigest())
    if raw_manifest is None:
        raise ValueError('invalid_service_package')
    value = manifest(json.loads(raw_manifest))
    if ({name: row[2] for name, row in members.items() if name != 'service.json'}
            != {r['path']: r['sha256'] for r in value['files']}):
        raise ValueError('service_package_inventory_mismatch')
    # A file cannot also be an ancestor directory.
    if any(str(p) in members for n in members for p in Path(n).parents if str(p) != '.'):
        raise ValueError('service_package_path_denied')
    return value, members


def unpack(raw, expected, selected=None):
    """In-memory compatibility form of inspect() for small callers and tests."""
    value, members = inspect(io.BytesIO(raw), expected, selected)
    return value, {name: raw[offset:offset + size] for name, (offset, size, _) in members.items()}


def install(stream, row, target):
    """Copy one verified member to a new 0644 file in bounded chunks, re-hashing it."""
    offset, size, expected = row
    temporary = target.with_name('.service-' + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, 'wb') as out:
            stream.seek(offset)
            digest, remaining = hashlib.sha256(), size
            while remaining:
                chunk = stream.read(min(CHUNK, remaining))
                if not chunk:
                    raise ValueError('service_package_member_denied')
                digest.update(chunk)
                out.write(chunk)
                remaining -= len(chunk)
            if digest.hexdigest() != expected:
                raise ValueError('service_package_inventory_mismatch')
            out.flush()
            os.fsync(out.fileno())
        if target.is_symlink() or target.exists():
            raise ValueError('service_package_path_denied')
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def regular_digest(path, *, uid, limit):
    """Streaming form of the receiving regular-file check: owner, mode, one link."""
    being_seed._path(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > limit):
            raise ValueError('trusted_receiving_code_required')
        digest, count = hashlib.sha256(), 0
        while chunk := stream.read(CHUNK):
            count += len(chunk)
            if count > limit:
                raise ValueError('trusted_receiving_code_required')
            digest.update(chunk)
    return digest.hexdigest()


def tree(root, *, uid, selected=None):
    """Receiving release inventory with streamed digests and the selected file bound."""
    selected = limits(selected)
    being_seed._path(root)
    info = root.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        raise ValueError('trusted_receiving_code_required')
    rows = []
    for p in sorted(root.rglob('*')):
        being_seed._path(p)
        info = p.stat()
        if info.st_uid != uid or info.st_mode & 0o022:
            raise ValueError('trusted_receiving_code_required')
        if p.is_dir():
            continue
        name = release_relative(p.relative_to(root).as_posix())
        if name == 'release.json':
            continue
        rows.append(dict(path=name, sha256=regular_digest(
            p, uid=uid, limit=max(selected['file_bytes'], MANIFEST_BYTES))))
        if len(rows) > MAX_FILES + 1:
            raise ValueError('receiving_code_too_large')
    return rows


def verify_tree(root, value, *, uid, selected=None):
    """Verify every installed file against the canonical manifest and inventory."""
    actual = tree(root, uid=uid, selected=selected)
    expected = [{'path': 'service.json', 'sha256': sha(canonical(value))}, *value['files']]
    if sorted(actual, key=lambda r: r['path']) != sorted(expected, key=lambda r: r['path']):
        raise ValueError('service_package_inventory_mismatch')
    regular_digest(root / value['entry'], uid=uid, limit=limits(selected)['file_bytes'])


@closed
def request(value):
    exact(value, 'schema service request_id package previous audience app', 'invalid_service_request')
    if (value['schema'] != 'dm.home-service-deploy/v1'
            or not isinstance(value['service'], str) or not NAME.fullmatch(value['service'])
            or not isinstance(value['request_id'], str)
            or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', value['request_id'])
            or value['previous'] is not None and not HEX.fullmatch(value['previous'])):
        raise ValueError('invalid_service_request')
    exact(value['package'], 'resource version file sha256', 'invalid_service_package_reference')
    p = value['package']
    if (not re.fullmatch('[a-f0-9]{32}', p['resource']) or not HEX.fullmatch(p['version'])
            or not HEX.fullmatch(p['sha256'])):
        raise ValueError('invalid_service_package_reference')
    relative(p['file'])
    exact(value['audience'], 'visibility recipients tribes', 'invalid_service_audience')
    exact(value['app'], 'title summary decision', 'invalid_service_app_metadata')
    if any(not isinstance(value['app'][k], str) or not 1 <= len(value['app'][k]) <= limit
           for k, limit in (('title', 1024), ('summary', 8192), ('decision', 1024))):
        raise ValueError('invalid_service_app_metadata')
    return value
