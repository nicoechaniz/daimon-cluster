"""Bounded client for one operator-selected systemd Accept=yes Unix socket.

The root-owned socket unit fixes the entire executor command and configuration;
stdin remains the closed existing deployment envelope, never an executable argv.
This transport works from the Home gateway with NoNewPrivileges retained.

The envelope is relayed in bounded chunks, never held whole. Its bound is the
selected grant's archive limit, which the gateway (never the owner) passes as
DM_HOME_SERVICE_ARCHIVE_BYTES; the receiving executor enforces its own copy of
the same limit from its protected receiver configuration.
"""
from __future__ import annotations

import argparse
import io
import os
from pathlib import Path
import socket
import stat
import sys

from .service_package import CHUNK, envelope_bytes, limits

MAX_INPUT = 32 * 1024**2 * 2 + 65536  # Historic default relay bound, kept as a floor.
MAX_OUTPUT = 16384


def input_limit(environ=os.environ):
    value = environ.get('DM_HOME_SERVICE_ARCHIVE_BYTES')
    if value is None:
        return MAX_INPUT
    if not value.isdigit():
        raise ValueError('service_socket_input_capacity')
    return max(MAX_INPUT, envelope_bytes(limits({'archive_bytes': int(value)})))


def exchange(path: Path, raw, *, seconds=185, limit=None):
    """Send bytes or a binary stream, half-close, and read at most MAX_OUTPUT."""
    limit = MAX_INPUT if limit is None else limit
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > limit:
            raise ValueError('service_socket_input_capacity')
        raw = io.BytesIO(raw)
    if not path.is_absolute():
        raise ValueError('service_socket_input_capacity')
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('service_socket_operator_required')
    info = path.lstat()
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0
            or info.st_mode & 0o007):
        raise ValueError('service_socket_operator_required')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(seconds)
        channel.connect(str(path))
        sent = 0
        try:
            while chunk := raw.read(CHUNK):
                sent += len(chunk)
                if sent > limit:
                    raise ValueError('service_socket_input_capacity')
                channel.sendall(chunk)
            channel.shutdown(socket.SHUT_WR)
        except BrokenPipeError:
            pass  # The worker refused early; its bounded reply still decides.
        result = bytearray()
        while True:
            chunk = channel.recv(min(4096, MAX_OUTPUT + 1 - len(result)))
            if not chunk:
                return bytes(result)
            result.extend(chunk)
            if len(result) > MAX_OUTPUT:
                raise ValueError('service_socket_output_capacity')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', required=True, type=Path)
    args = parser.parse_args()
    try:
        result = exchange(args.socket, sys.stdin.buffer, limit=input_limit())
        sys.stdout.buffer.write(result)
    except (OSError, ValueError):
        # No replay: the socket may already have dispatched its fixed worker.
        print('{"state":"unconfirmed"}')
        raise SystemExit(2) from None


if __name__ == '__main__':
    main()
